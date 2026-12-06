package scenarios

import (
	"net/http"
	"strings"
	"testing"

	"github.com/ethosagent/warden/test/harness"
)

// Two rate-limited allow entries for one host are independent (#648). The
// policy is {POST, 1/hour} then {GET, 2/hour}: a POST spends only the POST
// entry's budget, so GET still gets its own two, and a request refused by one
// entry is never charged to the other. Before #648 the two shared a bucket, so
// the POST left GET with one request instead of two.

const ratedHost = "rated.example.com"

func rateEntriesOpts() []harness.Option {
	return []harness.Option{
		harness.WithRatedAllow(ratedHost, "1/hour", "POST"),
		harness.WithRatedAllow(ratedHost, "2/hour", "GET"),
	}
}

func rateEntriesIndependent(t *testing.T, h *harness.H) {
	up := h.Upstream(ratedHost)
	do := func(method string) int {
		t.Helper()
		req, err := http.NewRequest(method, "https://"+ratedHost+"/v1/x", strings.NewReader("{}"))
		if err != nil {
			t.Fatal(err)
		}
		resp, err := h.Agent().Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, ratedHost, err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	if got := do(http.MethodPost); got != http.StatusOK {
		t.Fatalf("first POST = %d, want 200", got)
	}
	if got := do(http.MethodPost); got == http.StatusOK {
		t.Fatal("second POST allowed: the POST entry is 1/hour")
	}
	for i := 1; i <= 2; i++ {
		if got := do(http.MethodGet); got != http.StatusOK {
			t.Fatalf("GET %d = %d, want 200: the POST must not spend GET's own budget", i, got)
		}
	}
	if got := do(http.MethodGet); got == http.StatusOK {
		t.Fatal("third GET allowed: the GET entry is 2/hour")
	}
	if n := len(up.Requests()); n != 3 {
		t.Errorf("upstream saw %d requests, want 3 (refusals never reach it)", n)
	}
}
