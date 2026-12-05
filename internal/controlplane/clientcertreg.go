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

// FlagNoClientCertRegistry sets NoClientCertRegistry on every online view that
// can serve client certificates (it advertises identity/client-certs-v1: only
// such a worker can have proxy.clientCerts on) but not apply the registry's
// thumbprints and revocations (identity/client-cert-registry-v1), while the
// registry holds any. Such a worker ignores a registry revocation. A worker
// without client-certs-v1 cannot run the listener at all, so it is not flagged.
func FlagNoClientCertRegistry(views []dashboard.WorkerView, served bool) {
	for i := range views {
		v := &views[i]
		v.NoClientCertRegistry = served && v.Online &&
			slices.Contains(v.Caps, config.CapClientCertsV1) && !slices.Contains(v.Caps, config.CapClientCertRegistryV1)
	}
}

// servedClientCertRegistry reports whether the policy now served carries any
// registry machine certificate.
func (s *Server) servedClientCertRegistry() bool {
	wire, _, ok, _ := s.policy.snapshot()
	return ok && certRegistryServed(wire)
}
