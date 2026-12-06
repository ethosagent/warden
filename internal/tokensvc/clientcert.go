package tokensvc

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"slices"
	"time"

	"github.com/ethosagent/warden/internal/agentreg"
	"github.com/ethosagent/warden/internal/identity"
)

// MaxClientCertSize caps the presented leaf, in bytes of DER.
const MaxClientCertSize = 8 << 10

// CertKeyJKTPrefix marks a token_events.key_jkt value that is a certificate
// thumbprint (the base64url x5t#S256 of RFC 8705) rather than an RFC 7638 JWK
// thumbprint, so an audit can tell the two client-auth methods apart.
const CertKeyJKTPrefix = "x5t#S256:"

// ClientCertAuthenticator authenticates a headless client by its TLS client
// certificate (RFC 8705 tls_client_auth). *CertVerifier is the implementation.
type ClientCertAuthenticator interface {
	VerifyClientCert(ctx context.Context, der []byte, formClientID string) (Client, error)
}

// CertVerifier authenticates agents by machine client certificate: the leaf
// must chain to Roots, be valid now with the client-auth key usage, and be a
// trusted, unrevoked thumbprint of exactly one active agent in the registry
// (#378). That binding decides the agent; the form client_id must name it.
//
// The TLS handshake already proved the client holds the certificate's private
// key; this checks everything else. Only the leaf is considered, so no chain
// is ever built through client-supplied intermediates. Agents, Roots and Now
// are required; a verifier missing any of them fails every request closed.
type CertVerifier struct {
	Agents agentreg.Store
	// Roots holds the machine CA certificates (tokenService.headlessMTLS.caBundle).
	Roots *x509.CertPool
	Now   func() time.Time
}

// VerifyClientCert authenticates the DER leaf. formClientID is required and
// must equal the agent the certificate is bound to. Every failure is a *Error
// with Code invalid_client (temporarily_unavailable for a store failure); the
// client sees one fixed description for all of them.
func (v *CertVerifier) VerifyClientCert(ctx context.Context, der []byte, formClientID string) (Client, error) {
	if v == nil || v.Agents == nil || v.Roots == nil || v.Now == nil {
		return Client{}, fail(ReasonVerifierMisconfigured, "", "")
	}
	if len(der) == 0 || len(der) > MaxClientCertSize {
		return Client{}, fail(ReasonMalformed, "", "")
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return Client{}, fail(ReasonMalformed, "", "")
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:       v.Roots,
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		CurrentTime: v.Now(),
	}); err != nil {
		return Client{}, fail(ReasonCertInvalid, "", "")
	}
	sum := sha256.Sum256(der)
	fp := hex.EncodeToString(sum[:])

	// A full registry read per request: the registry has no thumbprint-indexed
	// lookup, and List is served from the store's in-memory snapshot. Add an
	// index to agentreg.Store if a very large fleet makes this show up.
	all, err := v.Agents.List(ctx)
	if err != nil {
		return Client{}, fail(ReasonAgentStoreUnavailable, "", "")
	}
	var owners []agentreg.Agent
	for _, a := range all {
		// A revocation anywhere refuses the certificate everywhere.
		if slices.Contains(a.RevokedCertThumbprints, fp) {
			return Client{}, fail(ReasonCertRevoked, "", "")
		}
		if slices.Contains(a.CertThumbprints, fp) {
			owners = append(owners, a)
		}
	}
	// The registry binds a certificate to one agent; anything else is not a
	// binding to rely on.
	if len(owners) != 1 {
		return Client{}, fail(ReasonCertNotRegistered, "", "")
	}
	agent := owners[0]
	if agent.Status != agentreg.StatusActive {
		return Client{}, fail(ReasonAgentDisabled, agent.ID, "")
	}
	if formClientID == "" || formClientID != agent.ID {
		return Client{}, fail(ReasonCertClientMismatch, agent.ID, "")
	}
	// cnf.jkt must name a registered key (workers check it). The certificate is
	// what proves possession here, so take the most recently registered key
	// (the registry keeps keys in registration order): during a rotation the
	// new key outlives the old one, and the token stays valid when the old key
	// is removed. An agent with no key cannot be issued a token that workers
	// would accept.
	if len(agent.Keys) == 0 || agent.Keys[len(agent.Keys)-1].JKT == "" {
		return Client{}, fail(ReasonUnknownKID, agent.ID, "")
	}
	return Client{AgentID: agent.ID, JKT: agent.Keys[len(agent.Keys)-1].JKT, CertX5t: identity.FormatX5tS256(sum)}, nil
}
