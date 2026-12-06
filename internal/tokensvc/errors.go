package tokensvc

import (
	"fmt"
	"time"
)

// OAuthCode is an RFC 6749 / RFC 8693 error code: the only part of a failure
// that reaches the wire.
type OAuthCode string

// The codes the token endpoint can answer with.
const (
	CodeInvalidRequest         OAuthCode = "invalid_request"
	CodeInvalidClient          OAuthCode = "invalid_client"
	CodeInvalidGrant           OAuthCode = "invalid_grant"
	CodeUnauthorizedClient     OAuthCode = "unauthorized_client"
	CodeInvalidScope           OAuthCode = "invalid_scope"
	CodeInvalidTarget          OAuthCode = "invalid_target"
	CodeUnsupportedGrantType   OAuthCode = "unsupported_grant_type"
	CodeTemporarilyUnavailable OAuthCode = "temporarily_unavailable"
	// CodeRateLimited is answered with HTTP 429 and a Retry-After (RFC 6585).
	CodeRateLimited OAuthCode = "rate_limited"
)

// Reason says why a request failed, for logs and metrics only. It is a closed
// set of fixed words and never reaches the client: an unknown agent, an
// unknown kid, a bad signature and a disabled agent all answer the same
// invalid_client, so the response does not reveal which agent ids exist.
type Reason string

// The closed reason set.
const (
	ReasonAgentUnknown           Reason = "agent_unknown"
	ReasonUnknownKID             Reason = "unknown_kid"
	ReasonBadSignature           Reason = "bad_signature"
	ReasonAgentDisabled          Reason = "agent_disabled"
	ReasonReplay                 Reason = "replay"
	ReasonWrongAud               Reason = "wrong_aud"
	ReasonWrongIss               Reason = "wrong_iss"
	ReasonExpired                Reason = "expired"
	ReasonNotYetValid            Reason = "not_yet_valid"
	ReasonLifetimeTooLong        Reason = "lifetime_too_long"
	ReasonAlgNotAllowed          Reason = "alg_not_allowed"
	ReasonMalformed              Reason = "malformed"
	ReasonTooLarge               Reason = "too_large"
	ReasonAgentStoreUnavailable  Reason = "agent_store_unavailable"
	ReasonReplayStoreUnavailable Reason = "replay_store_unavailable"
	ReasonVerifierMisconfigured  Reason = "verifier_misconfigured"

	// Reasons of the exchange after the agent authenticated.
	ReasonUnsupportedTokenType    Reason = "unsupported_token_type"
	ReasonInvalidTarget           Reason = "invalid_target"
	ReasonSubjectInvalid          Reason = "subject_invalid"
	ReasonSubjectExpired          Reason = "subject_expired"
	ReasonIdPUnavailable          Reason = "idp_unavailable"
	ReasonUserBlocked             Reason = "user_blocked"
	ReasonBlockStoreUnavailable   Reason = "block_store_unavailable"
	ReasonGroupNotAllowed         Reason = "group_not_allowed"
	ReasonScopeNotAllowed         Reason = "scope_not_allowed"
	ReasonSessionRevoked          Reason = "session_revoked"
	ReasonSessionStoreUnavailable Reason = "session_store_unavailable"
	ReasonTokenTooLarge           Reason = "token_too_large"
	ReasonSignerUnavailable       Reason = "signer_unavailable"
	ReasonEventStoreUnavailable   Reason = "event_store_unavailable"
	ReasonRateLimited             Reason = "rate_limited"

	// ReasonHeadlessNotEnabled is the headless grant for an agent whose
	// registry record has headless issuance off or no valid service owner.
	ReasonHeadlessNotEnabled Reason = "headless_not_enabled"
	// ReasonCertNotRegistered: the exchange asked to bind the token to a machine
	// certificate (x5t_s256) that is not one of the authenticated agent's
	// trusted registry thumbprints, or is not a thumbprint at all (#378).
	ReasonCertNotRegistered Reason = "cert_not_registered"
	// Reasons of mTLS client authentication (tls_client_auth, #818): the
	// presented certificate does not chain to the machine CA, is not valid now
	// or lacks the client-auth key usage; it is revoked in the registry; the
	// form client_id is absent or names another agent than the certificate.
	ReasonCertInvalid        Reason = "cert_invalid"
	ReasonCertRevoked        Reason = "cert_revoked"
	ReasonCertClientMismatch Reason = "cert_client_mismatch"
)

// AllReasons is the closed Reason enum: the label set of
// warden_cp_tokens_denied_total and the values of token_events.reason. A
// reason that is not in it never reaches a label or a row.
func AllReasons() []Reason {
	return []Reason{
		ReasonMalformed, ReasonTooLarge, ReasonAlgNotAllowed, ReasonUnknownKID, ReasonBadSignature,
		ReasonWrongIss, ReasonWrongAud, ReasonExpired, ReasonLifetimeTooLong, ReasonReplay,
		ReasonAgentUnknown, ReasonAgentDisabled, ReasonNotYetValid,
		ReasonAgentStoreUnavailable, ReasonReplayStoreUnavailable, ReasonVerifierMisconfigured,
		ReasonUnsupportedTokenType, ReasonInvalidTarget, ReasonSubjectInvalid, ReasonSubjectExpired,
		ReasonIdPUnavailable, ReasonUserBlocked, ReasonBlockStoreUnavailable, ReasonGroupNotAllowed,
		ReasonScopeNotAllowed, ReasonSessionRevoked, ReasonTokenTooLarge, ReasonSignerUnavailable,
		ReasonSessionStoreUnavailable, ReasonEventStoreUnavailable, ReasonRateLimited,
		ReasonHeadlessNotEnabled, ReasonCertNotRegistered,
		ReasonCertInvalid, ReasonCertRevoked, ReasonCertClientMismatch,
	}
}

// KnownReason reports whether r is in the closed enum.
func KnownReason(r Reason) bool {
	for _, k := range AllReasons() {
		if k == r {
			return true
		}
	}
	return false
}

// Error is a token endpoint failure. Code is what the client sees; Reason,
// AgentID and JTI are for logs and metrics.
//
// AgentID is set only when the assertion's iss passed agentid.ValidID, so it
// is safe to log. JTI is an 8-hex prefix of sha256(jti), never the jti. Error
// never includes the assertion or any claim value.
type Error struct {
	Code    OAuthCode
	Reason  Reason
	AgentID string
	JTI     string
	// Verified is set by Service.Exchange once the agent's assertion verified:
	// only then is AgentID proven rather than claimed, and only then is the
	// outcome recorded in token_events.
	Verified bool
	// RetryAfter is how long a rate_limited caller should wait (at least one
	// second); zero on every other error.
	RetryAfter time.Duration
}

// Error implements error with fixed words only.
func (e *Error) Error() string {
	return fmt.Sprintf("tokensvc: %s (%s)", e.Code, e.Reason)
}
