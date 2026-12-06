package tokensvc

import (
	"context"
	"errors"
	"regexp"
	"slices"
	"time"

	"github.com/ethosagent/warden/internal/agentreg"
	"github.com/ethosagent/warden/internal/identity"
	"github.com/ethosagent/warden/internal/ratelimit"
)

// ServicePrincipalIdPIss is the idp_iss of a headless token. A service
// principal has no IdP; the constant is not a URL, so it can never equal a
// configured identity.issuer and a token of this kind cannot be mistaken for
// one an IdP vouched for.
const ServicePrincipalIdPIss = "urn:warden:service-principal"

var serviceSubRE = regexp.MustCompile(`^svc:[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$`)

// HeadlessRequest is one client_credentials request, already parsed from the
// form. There is no subject token: the machine proves itself with its
// registered key alone.
type HeadlessRequest struct {
	ClientAssertion string
	// ClientCertDER is the leaf certificate the client presented in the TLS
	// handshake (tls_client_auth), set by the endpoint only when the feature is
	// on and no assertion was sent. Exactly one of the two authenticates.
	ClientCertDER []byte
	// ClientID is the form client_id: optional with an assertion (when set it
	// must equal the assertion's iss), required with a certificate (it must
	// equal the agent the certificate is bound to).
	ClientID           string
	Scope              string
	Audience           string
	RequestedTokenType string
}

// IssueHeadless runs one headless issuance (RFC 6749 client_credentials with
// RFC 7523 private_key_jwt client authentication): an unattended agent gets a
// Warden token whose sub is the agent's registered service owner and whose
// act.sub is the agent id. Everything after the client authenticates is the
// exchange's: the same ttl, cnf.jkt binding, scope rule, denial reasons,
// token_events rows and metrics.
//
// The order is: request shape, agent assertion, agent re-read (status, key),
// headless switch, block list of the service owner, scope, session, mint. A
// store or key failure fails closed.
func (s *Service) IssueHeadless(ctx context.Context, req HeadlessRequest) (*Issued, error) {
	return s.observe(ctx, func(st *exchangeState) (*Issued, error) { return s.headless(ctx, req, st) })
}

func (s *Service) headless(ctx context.Context, req HeadlessRequest, st *exchangeState) (*Issued, error) {
	if req.Audience != "" && req.Audience != identity.WardenAudience {
		return nil, &Error{Code: CodeInvalidTarget, Reason: ReasonInvalidTarget}
	}
	switch req.RequestedTokenType {
	case "", TokenTypeJWT, TokenTypeAccessToken:
	default:
		return nil, &Error{Code: CodeInvalidRequest, Reason: ReasonUnsupportedTokenType}
	}
	var client Client
	var err error
	switch {
	case req.ClientCertDER != nil && req.ClientAssertion != "":
		// One method per request; the endpoint never sends both.
		return nil, fail(ReasonMalformed, "", "")
	case req.ClientCertDER != nil:
		if s.cfg.CertClients == nil {
			return nil, fail(ReasonVerifierMisconfigured, "", "")
		}
		client, err = s.cfg.CertClients.VerifyClientCert(ctx, req.ClientCertDER, req.ClientID)
	default:
		client, err = s.cfg.Clients.VerifyClientAssertionFor(ctx, req.ClientAssertion, req.ClientID)
	}
	if err != nil {
		return nil, err
	}
	st.client, st.verified = client, true
	deny := func(code OAuthCode, r Reason) (*Issued, error) {
		return nil, &Error{Code: code, Reason: r, AgentID: client.AgentID}
	}
	// The thumbprint of the key that verified the assertion, or of the
	// certificate that authenticated the client, is recorded on every row of
	// this request; it is public material only.
	st.keyJKT = client.JKT
	if client.CertX5t != "" {
		st.keyJKT = CertKeyJKTPrefix + client.CertX5t
	}
	// A per-agent budget exists only for a proven agent id, as in Exchange.
	if e := s.allow(s.cfg.AgentLimiter, client.AgentID, client.AgentID); e != nil {
		return nil, e
	}

	agent, err := s.cfg.Agents.Get(ctx, client.AgentID)
	switch {
	case errors.Is(err, agentreg.ErrNotFound):
		return deny(CodeInvalidClient, ReasonAgentUnknown)
	case err != nil:
		return deny(CodeTemporarilyUnavailable, ReasonAgentStoreUnavailable)
	case agent.Status != agentreg.StatusActive:
		return deny(CodeInvalidClient, ReasonAgentDisabled)
	case !hasKey(agent, client.JKT):
		return deny(CodeInvalidClient, ReasonUnknownKID)
	}
	// The certificate must still be one the agent trusts: the registry may have
	// changed since the verifier read it (revoked thumbprints are not trusted).
	boundCert := ""
	if client.CertX5t != "" {
		var ok bool
		if boundCert, ok = s.certBinding(agent, client.CertX5t); !ok || boundCert == "" {
			return deny(CodeInvalidClient, ReasonCertNotRegistered)
		}
	}
	// Default off and fail closed: the admin's switch and a well-formed
	// service principal are both required, whatever the store holds.
	if !agent.HeadlessEnabled || !serviceSubRE.MatchString(agent.ServiceOwner) {
		return deny(CodeUnauthorizedClient, ReasonHeadlessNotEnabled)
	}
	owner := agent.ServiceOwner
	st.idpIss, st.sub = ServicePrincipalIdPIss, owner
	// The owner's budget bounds what one service principal can mint across
	// every machine it owns. It is charged only for a proven key of an enabled
	// headless agent, so a forged assertion or a switched-off agent cannot
	// spend it, and only after the per-agent budget passed.
	if e := s.allowOwner(owner, client.AgentID); e != nil {
		return nil, e
	}

	// The service owner is blocked like a user: one entry cuts every machine
	// it owns. No email: a service principal has none.
	blocked, err := s.cfg.Blocks.IsBlocked(ctx, owner, "")
	if err != nil {
		return deny(CodeTemporarilyUnavailable, ReasonBlockStoreUnavailable)
	}
	if blocked {
		return deny(CodeInvalidGrant, ReasonUserBlocked)
	}

	// The machine carries exactly the groups the admin registered it for:
	// serviceGroups when set (validated to be a subset of allowedGroups, and
	// re-checked here in case the store holds an older or hand-edited row),
	// else all of allowedGroups.
	groups, ok := headlessGroups(agent)
	if !ok {
		return deny(CodeUnauthorizedClient, ReasonHeadlessNotEnabled)
	}
	subject := &identity.Subject{Sub: owner, Groups: groups, AgentID: client.AgentID}
	return s.mint(ctx, client, agent, principal{
		subject: subject, idpIss: ServicePrincipalIdPIss, groups: subject.Groups,
		// A service token has no upstream proof: it is issued now, so a past
		// session revoke does not stop it. The kill switches are the block
		// list and the registry status.
		issuedAt: s.cfg.Now(),
		// A certificate client's token is bound to that certificate (cnf
		// x5t#S256), as RFC 8705 asks; an assertion client's is not.
		boundCert: boundCert,
	}, req.Scope)
}

// headlessGroups returns the groups a headless token of agent carries. With
// ServiceGroups set it is those, and every one must be in AllowedGroups: a
// stored row that breaks the rule fails closed rather than minting a group
// nobody delegated.
func headlessGroups(a agentreg.Agent) ([]string, bool) {
	if len(a.ServiceGroups) == 0 {
		return append([]string(nil), a.AllowedGroups...), true
	}
	for _, g := range a.ServiceGroups {
		if !slices.Contains(a.AllowedGroups, g) {
			return nil, false
		}
	}
	return append([]string(nil), a.ServiceGroups...), true
}

// OwnerLimiter is the per-service-owner budget of headless issuance. Unlike a
// ratelimit.RateLimiter it can fail; a failure denies (fail closed). It is
// also the seam for a future limiter shared across control plane replicas
// (whose backing store can be unreachable): implement it and set
// Config.OwnerLimiter; today's in-memory one is per replica.
type OwnerLimiter interface {
	Allow(key string, now time.Time) (ok bool, retryAfter time.Duration, err error)
}

// OwnerLimiterFrom adapts an in-memory ratelimit.RateLimiter (which cannot
// fail) to an OwnerLimiter. nil stays nil: no per-owner budget.
func OwnerLimiterFrom(l ratelimit.RateLimiter) OwnerLimiter {
	if l == nil {
		return nil
	}
	return infallibleOwnerLimiter{l}
}

type infallibleOwnerLimiter struct{ l ratelimit.RateLimiter }

func (i infallibleOwnerLimiter) Allow(key string, now time.Time) (bool, time.Duration, error) {
	ok, wait := i.l.Allow(key, now)
	return ok, wait, nil
}

// allowOwner charges the service owner's budget. A refusal is a 429; so is a
// limiter error, because an unreadable budget must never mean unlimited.
func (s *Service) allowOwner(owner, agent string) *Error {
	l := s.cfg.OwnerLimiter
	if l == nil {
		return nil
	}
	ok, wait, err := l.Allow(owner, s.cfg.Now())
	if err == nil && ok {
		return nil
	}
	if err != nil || wait < time.Second {
		wait = time.Second
	}
	return &Error{Code: CodeRateLimited, Reason: ReasonRateLimited, AgentID: agent, RetryAfter: wait}
}
