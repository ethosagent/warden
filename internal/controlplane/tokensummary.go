package controlplane

import (
	"net/http"
	"sort"

	"github.com/ethosagent/warden/internal/tokensvc"
)

// The token-service summary (#726): the issued and denied counters of
// tokensvc.Metrics, read-only, for the console's Fleet page. Until the
// control plane has a /metrics endpoint (W-P5-RETN-06) this is the only place
// an operator sees them.
//
//	GET /dashboard/api/token-service   viewer (console.auth oidc)
//
// The totals are per replica and since this process started: they reset on a
// restart and are not summed across control planes. A denial before the client
// assertion verified (rate_limited, a malformed or unverifiable assertion) has
// no token_events row, so denied totals can exceed the rows. The body holds
// counts only, keyed by the closed denial reason and by registered agent id:
// no token, pseudonym, subject, address or request value. Without the token
// service the route is 404.

const tokenSummaryPath = "/dashboard/api/token-service"

// TokenMetrics returns the token service's counters, or nil when the token
// service is not enabled. Every Metrics method is nil-safe.
func (s *Server) TokenMetrics() *tokensvc.Metrics {
	return s.cfg.TokenEdge.Metrics
}

type tokenCount struct {
	Name  string `json:"name"`
	Count int64  `json:"count"`
}

// tokenSummaryResponse is the body of GET /dashboard/api/token-service. The
// lists are sorted by name so the page and tests read a stable order;
// DeniedByReason lists every reason in the closed enum, zeros included.
type tokenSummaryResponse struct {
	Scope          string       `json:"scope"`
	Since          string       `json:"since"`
	IssuedTotal    int64        `json:"issued_total"`
	IssuedByAgent  []tokenCount `json:"issued_by_agent"`
	DeniedTotal    int64        `json:"denied_total"`
	DeniedByReason []tokenCount `json:"denied_by_reason"`
}

// tokenSummary builds the response from the live counters.
func (s *Server) tokenSummary() tokenSummaryResponse {
	m := s.TokenMetrics()
	out := tokenSummaryResponse{
		Scope: "replica", Since: rfc3339(s.tokenMetricsSince),
		IssuedByAgent: []tokenCount{}, DeniedByReason: []tokenCount{},
	}
	for agent, n := range m.IssuedSnapshot() {
		out.IssuedTotal += n
		out.IssuedByAgent = append(out.IssuedByAgent, tokenCount{Name: agent, Count: n})
	}
	for r, n := range m.DeniedSnapshot() {
		out.DeniedTotal += n
		out.DeniedByReason = append(out.DeniedByReason, tokenCount{Name: string(r), Count: n})
	}
	byName := func(l []tokenCount) {
		sort.Slice(l, func(i, j int) bool { return l[i].Name < l[j].Name })
	}
	byName(out.IssuedByAgent)
	byName(out.DeniedByReason)
	return out
}

// handleTokenSummary serves GET /dashboard/api/token-service.
func (s *Server) handleTokenSummary(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	writeAuthJSON(w, http.StatusOK, s.tokenSummary())
}

// mountTokenSummary mounts the summary route. Without the token service it is 404
// (the counters are nil-safe, so a unit-test server with none reads zeros). In oidc mode it runs behind requireRole like every
// admin route (viewer and up); in none mode the console has no roles and, like
// every other dashboard read, the totals are open.
func (s *Server) mountTokenSummary(mux *http.ServeMux, classify func(*http.Request) (authzRow, bool), oidc bool) {
	if s.cfg.Tokens == nil {
		mux.Handle(tokenSummaryPath, http.NotFoundHandler())
		return
	}
	h := http.HandlerFunc(s.handleTokenSummary)
	if oidc {
		table := authzTable()
		mux.Handle(tokenSummaryPath, methodOnly(http.MethodGet, s.apiKeyWrap(s.sessionAuditWrap(classify,
			requireRoleKeys(h, table, s.cfg.Console, s.cfg.Logger, s.apiKeyCounts, s.keyOwnerBlocked)))))
		return
	}
	mux.Handle(tokenSummaryPath, methodOnly(http.MethodGet, s.sessionAuditWrap(classify, h)))
}
