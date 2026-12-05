package controlplane

import (
	"fmt"
	"time"

	"github.com/ethosagent/warden/internal/integration"
)

// Unsigned control plane, signed-bundle worker (W-P2-SBND, #789). A worker with
// pinned bundle keys sends the signed-bundle Accept header. When the control
// plane resolved --bundles to off it serves only the legacy policy, which the
// worker refuses, so the worker stalls and nothing on the control plane said
// why. The first such pull per worker raises one bundle_unsigned_requested
// Finding and flags the worker in the fleet view (NoSignedBundles). The state
// is in memory and the mode is fixed at boot, so a restart with signed bundles
// clears it, and a CP that serves bundles never raises it. /healthz is left
// alone: the control plane itself is healthy, and a Finding reaches the
// operator's sinks where a probe would only restart it.
const (
	// findingBundleUnsignedRequested is the rule id and the DedupKey prefix.
	findingBundleUnsignedRequested = "bundle_unsigned_requested"
	// unsignedBundleRefinding is the least time between two Findings for one
	// worker that keeps asking. The stored alert auto-resolves after 15 minutes
	// (integration.DefaultResolveTTL), so a daily repeat keeps a still-stalled
	// worker visible without notifying on every long poll.
	unsignedBundleRefinding = 24 * time.Hour
)

// noteUnsignedBundleAsk is the policy server's hook for a worker that asked for
// a signed bundle from a control plane serving none.
func (s *Server) noteUnsignedBundleAsk(proxyID string) {
	if !s.registry.NoteSignedBundleAsk(proxyID) {
		return
	}
	s.publishFinding(bundleUnsignedRequestedFinding(proxyID, s.cfg.Clock.Now()))
}

// bundleUnsignedRequestedFinding is the medium Finding for one worker. The
// evidence is the worker id and the mode only: no key material.
func bundleUnsignedRequestedFinding(proxyID string, now time.Time) integration.Finding {
	return integration.Finding{
		RuleID:   findingBundleUnsignedRequested,
		Category: "security",
		Severity: integration.SevMedium,
		Subject:  integration.Subject{Tool: "bundles"},
		Summary: fmt.Sprintf("Worker %q asked for a signed policy bundle but this control plane serves none (bundles off): the worker cannot load policy; run the control plane with signed bundles or remove the worker's bundle key pins",
			proxyID),
		Evidence: integration.Evidence(fmt.Sprintf("worker_id=%s bundles_mode=off", proxyID)),
		DedupKey: findingBundleUnsignedRequested + ":" + proxyID,
		Ts:       now,
	}
}
