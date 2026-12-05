package controlplane

import (
	"slices"

	"github.com/ethosagent/warden/internal/config"
	"github.com/ethosagent/warden/internal/dashboard"
)

// certRegistryServed reports whether the served registry holds any machine
// certificate thumbprint, trusted or revoked (#378).
func certRegistryServed(w policyWire) bool {
	for _, a := range w.RegisteredAgents {
		if len(a.Certs) > 0 || len(a.RevokedCerts) > 0 {
			return true
		}
	}
	return false
}

// FlagNoClientCertRegistry sets NoClientCertRegistry on every online view whose
// caps lack identity/client-cert-registry-v1 while the registry holds any machine
// certificate. Such a worker ignores a registry revocation, and treats a token
// bound to a certificate (cnf x5t#S256) as an ordinary bearer token, which makes
// the binding void. A worker that never advertised the capability is flagged
// whether or not it runs client certificates, because bound tokens can reach any
// worker.
func FlagNoClientCertRegistry(views []dashboard.WorkerView, served bool) {
	for i := range views {
		v := &views[i]
		v.NoClientCertRegistry = served && v.Online && !slices.Contains(v.Caps, config.CapClientCertRegistryV1)
	}
}

// servedClientCertRegistry reports whether the policy now served carries any
// registry machine certificate.
func (s *Server) servedClientCertRegistry() bool {
	wire, _, ok, _ := s.policy.snapshot()
	return ok && certRegistryServed(wire)
}
