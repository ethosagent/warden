package dashboard

import (
	"strings"
	"testing"
)

// TestIndexTokenSummaryCard pins the Fleet page's token service card (#726):
// it is hidden until the API answers, reads GET /dashboard/api/token-service
// through api(), hides itself on 404/403/401, and builds every value with
// textContent (no innerHTML) so a name from the API is never markup.
func TestIndexTokenSummaryCard(t *testing.T) {
	html := servedIndex(t)
	if !strings.Contains(html, `id="tsum-card" style="margin-bottom:16px; display:none"`) {
		t.Error("the token service card must start hidden")
	}
	a := strings.Index(html, "async function loadTokenSummary()")
	if a < 0 {
		t.Fatal("index.html has no loadTokenSummary")
	}
	end := strings.Index(html[a:], "function fleetStat(")
	if end < 0 {
		t.Fatal("cannot bound loadTokenSummary")
	}
	fn := html[a : a+end]
	for _, want := range []string{"api('GET','/dashboard/api/token-service')", "r.status===404", "card.style.display='none'", "textContent"} {
		if !strings.Contains(fn, want) {
			t.Errorf("loadTokenSummary lacks %q", want)
		}
	}
	if strings.Contains(fn, "innerHTML") {
		t.Error("loadTokenSummary must not use innerHTML")
	}
	if !strings.Contains(html, "loadTokenSummary();") {
		t.Error("loadFleet must load the summary")
	}
}
