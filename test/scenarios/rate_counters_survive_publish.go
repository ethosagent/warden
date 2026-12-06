package scenarios

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/ethosagent/warden/test/harness"
)

// Rate-limit windows survive a policy publish (#820). The rated host is
// 2/hour; its budget is spent, then an admin publishes a narrowing edit (an
// unrelated allow entry is removed, the rated entry is untouched). Before #820
// every publish rebuilt the worker's counters, so the budget refilled.

const (
	carryRatedHost = "carry-rated.example.com"
	carryOtherHost = "carry-other.example.com"
)

func rateCountersSurvivePublishOpts() []harness.Option {
	return []harness.Option{
		harness.WithVersionedPolicyStore(),
		harness.WithControlPlaneAdminToken(),
		harness.WithAdminAudit(),
		harness.Allow(carryOtherHost),
		harness.WithRatedAllow(carryRatedHost, "2/hour"),
	}
}

func rateCountersSurvivePublish(t *testing.T, h *harness.H) {
	h.Upstream(carryRatedHost)
	h.Upstream(carryOtherHost)
	get := func() int {
		t.Helper()
		resp, err := h.Agent().Get("https://" + carryRatedHost + "/x")
		if err != nil {
			return -1 // the CONNECT gate refused the tunnel (budget spent)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	for i := 1; i <= 2; i++ {
		if got := get(); got != http.StatusOK {
			t.Fatalf("request %d = %d, want 200", i, got)
		}
	}
	if got := get(); got == http.StatusOK {
		t.Fatal("third request allowed: the entry is 2/hour")
	}

	// Publish a narrowing edit: keep every entry except the unrelated host.
	cp := h.CP()
	resp, err := cp.Send(http.MethodGet, "/dashboard/api/policy", nil, nil)
	if err != nil || resp.Status != http.StatusOK {
		t.Fatalf("GET /dashboard/api/policy = %d, %v", resp.Status, err)
	}
	var cur struct {
		Allowlist []map[string]any `json:"allowlist"`
		Denylist  []map[string]any `json:"denylist"`
	}
	if err := json.Unmarshal(resp.Body, &cur); err != nil {
		t.Fatal(err)
	}
	var kept []map[string]any
	for _, e := range cur.Allowlist {
		if e["domain"] != carryOtherHost {
			kept = append(kept, e)
		}
	}
	if len(kept) == len(cur.Allowlist) {
		t.Fatalf("the unrelated entry %s is not in the served allowlist", carryOtherHost)
	}
	body, err := json.Marshal(map[string]any{"allowlist": kept, "denylist": cur.Denylist})
	if err != nil {
		t.Fatal(err)
	}
	hdr := http.Header{}
	hdr.Set("If-Match", `"v1"`)
	r, err := cp.SendBearer(h.ControlPlaneAdminToken(), http.MethodPost, "/dashboard/api/policy", hdr, body)
	if err != nil || r.Status != http.StatusOK {
		t.Fatalf("publish = %d %s, %v; want 200", r.Status, r.Body, err)
	}
	h.Eventually("worker to enforce the narrowed policy", func() bool {
		status, _ := h.ConnectReplyAt(0, carryOtherHost+":443", "")
		return status == http.StatusForbidden
	})

	if got := get(); got == http.StatusOK {
		t.Fatal("budget refilled by the publish: request admitted after the window was spent")
	}
}
