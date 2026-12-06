package dashboard

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ethosagent/warden/internal/analytics"
	"github.com/ethosagent/warden/internal/config"
	"github.com/ethosagent/warden/internal/mcp"
	"github.com/ethosagent/warden/internal/mcp/gateway"
)

type mcpUserView struct {
	Enabled bool `json:"enabled"`
	Tools   []struct {
		Tool          string                            `json:"tool"`
		Calls         int                               `json:"calls"`
		Allowed       int                               `json:"allowed"`
		Denied        int                               `json:"denied"`
		Present       bool                              `json:"present"`
		FirstSeen     string                            `json:"firstSeen"`
		LastSeen      string                            `json:"lastSeen"`
		RequestSchema map[string]map[string]interface{} `json:"requestSchema"`
	} `json:"tools"`
}

func mcpUserServer(t *testing.T, events []analytics.Event) (http.Handler, *countingDataSource) {
	t.Helper()
	cds := &countingDataSource{inner: &fakeDataSource{events: events}}
	srv := NewServer(cds, config.Policy{}, &fakeSecretProvider{values: map[string]string{}})
	srv.SetWriteGuard(AllowUngatedWritesForTests)
	srv.SetMCPFleet(func(string) ([]gateway.InventoryItem, map[string]mcp.ToolProfileView) {
		return []gateway.InventoryItem{
				{Name: "read_file", FirstSeen: mcpInvFirst, LastSeen: mcpInvLast},
				{Name: "write_file"}, {Name: "never_called"}},
			map[string]mcp.ToolProfileView{
				"read_file\x00request":   {Fields: map[string]mcp.FieldProfileView{"path": {Types: []string{"string"}, SeenCount: 3}}},
				"orphan_tool\x00request": {Fields: map[string]mcp.FieldProfileView{"x": {Types: []string{"string"}, SeenCount: 1}}},
			}
	})
	return srv.Handler(), cds
}

func mcpUserGet(t *testing.T, h http.Handler, query string) mcpUserView {
	t.Helper()
	rr := doGet(t, h, "/dashboard/api/mcp"+query)
	if rr.Code != http.StatusOK {
		t.Fatalf("mcp%s: status %d (%s)", query, rr.Code, rr.Body.String())
	}
	var v mcpUserView
	if err := json.Unmarshal(rr.Body.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// Fixed event times; the fake inventory reports read_file as first seen long
// before and last seen well after every event (fleet-wide refreshes).
var (
	mcpBase     = time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	mcpInvFirst = mcpBase.Add(-24 * time.Hour)
	mcpInvLast  = mcpBase.Add(time.Hour)
)

func mcpUserEvents() []analytics.Event {
	return []analytics.Event{
		{Timestamp: mcpBase, Protocol: "mcp", Tool: "read_file", Decision: "allow", UserSub: "sub-alice", UserEmail: "alice@corp"},
		{Timestamp: mcpBase.Add(time.Minute), Protocol: "mcp", Tool: "read_file", Decision: "deny", UserSub: "sub-alice", UserEmail: "alice@corp"},
		{Timestamp: mcpBase.Add(2 * time.Minute), Protocol: "mcp", Tool: "write_file", Decision: "allow", UserSub: "sub-bob", UserEmail: "bob@corp"},
		{Timestamp: mcpBase.Add(3 * time.Minute), Protocol: "mcp", Tool: "read_file", Decision: "allow", UserSub: "sub-bob", UserEmail: "bob@corp"},
	}
}

func TestMCPUserFilter(t *testing.T) {
	h, _ := mcpUserServer(t, mcpUserEvents())

	all := mcpUserGet(t, h, "")
	if len(all.Tools) != 4 { // read_file, write_file, never_called, orphan_tool
		t.Fatalf("unfiltered tools = %d, want 4 (inventory and schema rows kept)", len(all.Tools))
	}

	for _, who := range []string{"alice@corp", "ALICE@Corp", "sub-alice", "%20sub-alice%20"} {
		v := mcpUserGet(t, h, "?user="+who)
		if len(v.Tools) != 1 || v.Tools[0].Tool != "read_file" {
			t.Fatalf("user=%s tools = %+v, want only read_file", who, v.Tools)
		}
		rf := v.Tools[0]
		if rf.Calls != 2 || rf.Allowed != 1 || rf.Denied != 1 {
			t.Errorf("user=%s counts = %+v, want 2 calls 1 allowed 1 denied", who, rf)
		}
		// First/last seen come from her events only, never the fleet-wide
		// inventory timestamps.
		if rf.FirstSeen != mcpBase.Format(time.RFC3339) || rf.LastSeen != mcpBase.Add(time.Minute).Format(time.RFC3339) {
			t.Errorf("user=%s first/last seen = %s / %s, want her events %s / %s", who, rf.FirstSeen, rf.LastSeen,
				mcpBase.Format(time.RFC3339), mcpBase.Add(time.Minute).Format(time.RFC3339))
		}
		// Inventory/schema enrich the tool the user called; they are not filtered.
		if !rf.Present || rf.RequestSchema["path"] == nil {
			t.Errorf("user=%s read_file lost inventory/schema enrichment: %+v", who, rf)
		}
	}

	// Unfiltered keeps the inventory timestamps (the latest of inventory and events).
	for _, tl := range all.Tools {
		if tl.Tool == "read_file" && (tl.FirstSeen != mcpInvFirst.Format(time.RFC3339) || tl.LastSeen != mcpInvLast.Format(time.RFC3339)) {
			t.Errorf("unfiltered read_file first/last = %s / %s, want inventory %s / %s", tl.FirstSeen, tl.LastSeen,
				mcpInvFirst.Format(time.RFC3339), mcpInvLast.Format(time.RFC3339))
		}
	}

	bob := mcpUserGet(t, h, "?user=bob@corp")
	if len(bob.Tools) != 2 || bob.Tools[0].Tool != "read_file" || bob.Tools[0].Calls != 1 || bob.Tools[1].Tool != "write_file" {
		t.Errorf("bob view = %+v, want read_file(1) and write_file", bob.Tools)
	}

	if v := mcpUserGet(t, h, "?user="+url.QueryEscape("x' OR '1'='1")); len(v.Tools) != 0 {
		t.Errorf("injection value matched %+v, want none", v.Tools)
	}
}

// Each user, and no user, is its own cache key: one user's cached result is
// never served to another or to the unfiltered view.
func TestMCPUserCacheKeySeparation(t *testing.T) {
	h, cds := mcpUserServer(t, mcpUserEvents())
	calls := func(query, tool string) int {
		for _, tt := range mcpUserGet(t, h, query).Tools {
			if tt.Tool == tool {
				return tt.Calls
			}
		}
		return -1
	}
	if got := calls("?user=alice@corp", "read_file"); got != 2 {
		t.Fatalf("alice read_file = %d, want 2", got)
	}
	if got := calls("?user=bob@corp", "read_file"); got != 1 {
		t.Fatalf("bob read_file = %d (served alice's cache?), want 1", got)
	}
	if got := calls("", "read_file"); got != 3 {
		t.Fatalf("unfiltered read_file = %d (served a user's cache?), want 3", got)
	}
	if got := cds.count(); got != 3 {
		t.Fatalf("GetEvents = %d, want 3 (one per distinct key)", got)
	}
	// Repeats are cache hits, and a whitespace-padded user is the same key.
	calls("?user=alice@corp", "read_file")
	calls("?user=%20alice@corp%20", "read_file")
	calls("", "read_file")
	if got := cds.count(); got != 3 {
		t.Fatalf("GetEvents after repeats = %d, want 3 (cached)", got)
	}
}

func TestMCPUserParamBoundAndNUL(t *testing.T) {
	h, _ := mcpUserServer(t, mcpUserEvents())
	if rr := doGet(t, h, "/dashboard/api/mcp?user="+strings.Repeat("a", 320)); rr.Code != http.StatusOK {
		t.Errorf("320 chars: status %d, want 200", rr.Code)
	}
	long := doGet(t, h, "/dashboard/api/mcp?user="+strings.Repeat("a", 321))
	if long.Code != http.StatusBadRequest {
		t.Errorf("321 chars: status %d, want 400", long.Code)
	}
	var body map[string]string
	if err := json.Unmarshal(long.Body.Bytes(), &body); err != nil || body["error"] == "" {
		t.Errorf("400 body = %q, want {\"error\":...}", long.Body.String())
	}
	if rr := doGet(t, h, "/dashboard/api/mcp?user=a%00b"); rr.Code != http.StatusBadRequest {
		t.Errorf("NUL in user: status %d, want 400", rr.Code)
	}
}
