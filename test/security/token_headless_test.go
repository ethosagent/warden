package security

import (
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/ethosagent/warden/test/fakes"
)

// The headless grant matrix (#377): client_credentials with private_key_jwt,
// no human. Each attack uses its own agent, because the cases share one stack
// and a kill switch (a disabled agent, a blocked owner) must not leak into the
// next case. A verified agent's refusal is one denied token_events row; an
// assertion that does not verify leaves no row and is pinned through the
// token_exchange_denied debug line.

const (
	headlessOKAgent       = "hl-ok"
	headlessOffAgent      = "hl-off"
	headlessDisabledAgent = "hl-disabled"
	headlessBlockedAgent  = "hl-blocked"
	headlessOtherAgent    = "hl-other"
	headlessOwnerOK       = "svc:team-ok"
	headlessOwnerBlocked  = "svc:team-blocked"
)

// headlessAttack posts the headless form of the agent agent(s) picks.
func headlessAttack(agent func(s *Stack) *Agent, extra url.Values, opts func(s *Stack) []fakes.AssertionOption) func(t testing.TB, s *Stack) Observed {
	return func(t testing.TB, s *Stack) Observed {
		var o []fakes.AssertionOption
		if opts != nil {
			o = opts(s)
		}
		return SeenReply(s.PostToken(t, s.HeadlessForm(agent(s), extra, o...)))
	}
}

func headlessAgent(id string) func(s *Stack) *Agent {
	return func(s *Stack) *Agent { return s.Agent(id) }
}

var headlessCases = []Case{
	{
		Name: "headless forged assertion: alg none", Path: PathToken, Unverified: true,
		Attack:     headlessAttack(headlessAgent(headlessOKAgent), nil, asOpts(fakes.AssertionHeader("alg", "none"))),
		WantStatus: http.StatusUnauthorized, WantBody: `"error":"invalid_client"`,
		WantReason: "malformed", WantLog: denied("invalid_client", "malformed"),
	},
	{
		Name: "headless forged assertion: foreign key under the agent's kid", Path: PathToken, Unverified: true,
		Attack: headlessAttack(headlessAgent(headlessOKAgent), nil, func(s *Stack) []fakes.AssertionOption {
			return []fakes.AssertionOption{fakes.AssertionSignedBy(fakes.NewAgentKey(s.tb, "hl-foreign"))}
		}),
		WantStatus: http.StatusUnauthorized, WantBody: `"error":"invalid_client"`,
		WantReason: "bad_signature", WantLog: denied("invalid_client", "bad_signature"),
	},
	{
		Name: "headless assertion of an agent nobody registered", Path: PathToken, Unverified: true,
		Attack: headlessAttack(func(s *Stack) *Agent {
			return &Agent{ID: "hl-nobody", Key: fakes.NewAgentKey(s.tb, "hl-nobody-key")}
		}, nil, nil),
		WantStatus: http.StatusUnauthorized, WantBody: `"error":"invalid_client"`,
		WantReason: "agent_unknown", WantLog: denied("invalid_client", "agent_unknown"),
	},
	{
		Name: "headless agent-b key claiming another headless agent", Path: PathToken, Unverified: true,
		Attack: headlessAttack(func(s *Stack) *Agent {
			return &Agent{ID: headlessOKAgent, Key: s.Agent(headlessOtherAgent).Key}
		}, nil, nil),
		WantStatus: http.StatusUnauthorized, WantBody: `"error":"invalid_client"`,
		WantReason: "unknown_kid", WantLog: denied("invalid_client", "unknown_kid"),
	},
	{
		Name: "headless disabled agent", Path: PathToken, Unverified: true,
		Setup:      func(t testing.TB, s *Stack) { s.SetAgentEnabled(t, headlessDisabledAgent, false) },
		Attack:     headlessAttack(headlessAgent(headlessDisabledAgent), nil, nil),
		WantStatus: http.StatusUnauthorized, WantBody: `"error":"invalid_client"`,
		WantReason: "agent_disabled", WantLog: denied("invalid_client", "agent_disabled"),
	},
	{
		Name: "headless not enabled for an authenticated agent", Path: PathToken,
		Covers:     []string{CoverToken("headless_not_enabled")},
		Attack:     headlessAttack(headlessAgent(headlessOffAgent), nil, nil),
		WantStatus: http.StatusBadRequest, WantBody: `"error":"unauthorized_client"`,
		WantResult: "denied", WantReason: "headless_not_enabled",
	},
	{
		Name: "headless blocked service owner", Path: PathToken,
		Setup:      func(t testing.TB, s *Stack) { s.BlockUser(t, headlessOwnerBlocked) },
		Attack:     headlessAttack(headlessAgent(headlessBlockedAgent), nil, nil),
		WantStatus: http.StatusBadRequest, WantBody: `"error":"invalid_grant"`,
		WantResult: "denied", WantReason: "user_blocked",
	},
	{
		Name: "headless with a subject token beside the assertion", Path: PathToken, Unverified: true,
		Attack: func(t testing.TB, s *Stack) Observed {
			return SeenReply(s.PostToken(t, s.HeadlessForm(s.Agent(headlessOKAgent), url.Values{
				"subject_token": {s.UserToken("user-1", []string{"eng"})}, "subject_token_type": {subjectTypeIDToken},
			})))
		},
		WantStatus: http.StatusBadRequest, WantBody: `"error":"invalid_request"`,
		WantReason: "unsupported_parameter", WantLog: denied("invalid_request", "unsupported_parameter"),
	},
	{
		Name: "headless with a bearer credential instead of an assertion", Path: PathToken, Unverified: true,
		Attack: func(t testing.TB, s *Stack) Observed {
			f := s.HeadlessForm(s.Agent(headlessOKAgent), nil)
			f.Del("client_assertion")
			f.Del("client_assertion_type")
			return SeenReply(s.Send(t, s.CP.HTTP, http.MethodPost, tokenPath, http.Header{
				"Content-Type":  {"application/x-www-form-urlencoded"},
				"Authorization": {"Bearer wak_stolen-api-key"},
			}, []byte(f.Encode())))
		},
		WantStatus: http.StatusBadRequest, WantBody: `"error":"invalid_request"`,
		WantReason: "authorization_header_not_allowed", WantLog: denied("invalid_request", "authorization_header_not_allowed"),
	},
	{
		Name: "headless audience other than the workers", Path: PathToken, Unverified: true,
		Attack:     headlessAttack(headlessAgent(headlessOKAgent), url.Values{"audience": {"https://attacker.example"}}, nil),
		WantStatus: http.StatusBadRequest, WantBody: `"error":"invalid_target"`,
		WantReason: "invalid_target", WantLog: denied("invalid_target", "invalid_target"),
	},
}

func TestHeadlessIssuance(t *testing.T) {
	s := StartStack(t, StackOptions{DebugCP: true})
	ok := s.RegisterHeadlessAgent(t, headlessOKAgent, fakes.NewAgentKey(t, "hl-ok-key"), headlessOwnerOK, "eng")
	s.RegisterHeadlessAgent(t, headlessOtherAgent, fakes.NewAgentKey(t, "hl-other-key"), headlessOwnerOK, "eng")
	s.RegisterHeadlessAgent(t, headlessDisabledAgent, fakes.NewAgentKey(t, "hl-disabled-key"), "svc:team-disabled", "eng")
	s.RegisterHeadlessAgent(t, headlessBlockedAgent, fakes.NewAgentKey(t, "hl-blocked-key"), headlessOwnerBlocked, "eng")
	s.RegisterAgent(t, headlessOffAgent, fakes.NewAgentKey(t, "hl-off-key"), "eng")
	s.PositiveControl(t, "token", func(t *testing.T) {
		var r Reply
		s.EventuallyAdvance("the headless endpoint to stop answering 503", 10*time.Second, func() bool {
			r = s.PostToken(t, s.HeadlessForm(ok, nil))
			return r.Status != http.StatusServiceUnavailable
		})
		if r.Status != http.StatusOK {
			t.Fatalf("headless issuance = %d %s, want a token", r.Status, r.Body)
		}
		tok := decodeAccessToken(t, s, r)
		c := decodeClaims(t, tok)
		if c.Sub != headlessOwnerOK || c.Act.Sub != headlessOKAgent || c.Cnf.JKT == "" || c.Exp-c.Iat != 900 {
			t.Fatalf("headless claims = %+v, want sub %s act.sub %s, bound, 900s", c, headlessOwnerOK, headlessOKAgent)
		}
	})
	Run(t, s, "token", headlessCases)
}
