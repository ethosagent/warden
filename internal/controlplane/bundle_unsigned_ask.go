package controlplane

import (
	"fmt"
	"sync"
	"time"

	"github.com/ethosagent/warden/internal/integration"
)

// Unsigned control plane, signed-bundle worker (W-P2-SBND, #789). A worker with
// pinned bundle keys sends the signed-bundle Accept header. When the control
// plane resolved --bundles to off it serves only the legacy policy, which the
// worker refuses, so the worker stalls and nothing on the control plane said
// why. The first such pull per worker raises one bundle_unsigned_requested
// Finding and flags the worker in the fleet view (NoSignedBundles), which the
// worker's next plain pull clears. The state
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

// unsignedBundleFindingCap bounds the per-worker Findings per window. The
// proxy id of an open or legacy-token control plane is an unchecked header, so
// without a cap a client cycling ids would write one alert row and notify the
// sinks per request. Past the cap one aggregate Finding per window stands in.
const unsignedBundleFindingCap = 50

// unsignedBundleLimiter is the window state of the per-worker Finding cap.
type unsignedBundleLimiter struct {
	mu          sync.Mutex
	windowStart time.Time
	count       int
	fleetAt     time.Time
}

// allowWorker reports whether one more per-worker Finding fits the window.
func (l *unsignedBundleLimiter) allowWorker(now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.windowStart.IsZero() || now.Sub(l.windowStart) >= unsignedBundleRefinding {
		l.windowStart, l.count = now, 0
	}
	if l.count >= unsignedBundleFindingCap {
		return false
	}
	l.count++
	return true
}

// allowFleet reports whether the aggregate Finding is due (once per window).
func (l *unsignedBundleLimiter) allowFleet(now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.fleetAt.IsZero() && now.Sub(l.fleetAt) < unsignedBundleRefinding {
		return false
	}
	l.fleetAt = now
	return true
}

// noteUnsignedBundleAsk is the policy server's hook for every pull to a control
// plane serving no bundles. It keeps the worker's flag current and raises the
// Finding: per worker for an authenticated worker with a well-formed id (up to
// the cap), otherwise one fleet-level Finding per window.
func (s *Server) noteUnsignedBundleAsk(p WorkerPrincipal, asked bool) {
	if !s.registry.NoteSignedBundleAsk(p.ProxyID, asked) {
		return
	}
	now := s.cfg.Clock.Now()
	if p.Kind != KindNone && proxyIDRe.MatchString(p.ProxyID) && s.unsignedAsk.allowWorker(now) {
		s.publishFinding(bundleUnsignedRequestedFinding(p.ProxyID, now))
		return
	}
	if s.unsignedAsk.allowFleet(now) {
		s.publishFinding(bundleUnsignedRequestedFleetFinding(now))
	}
}

// bundleUnsignedRequestedFleetFinding stands in for the per-worker Findings of
// callers that cannot be told apart (open mode, unchecked ids) or past the cap.
func bundleUnsignedRequestedFleetFinding(now time.Time) integration.Finding {
	return integration.Finding{
		RuleID:   findingBundleUnsignedRequested,
		Category: "security",
		Severity: integration.SevMedium,
		Subject:  integration.Subject{Tool: "bundles"},
		Summary:  "Workers asked for a signed policy bundle but this control plane serves none (bundles off): they cannot load policy; run the control plane with signed bundles or remove the workers' bundle key pins. See the fleet view for which",
		Evidence: integration.Evidence("workers=fleet bundles_mode=off"),
		DedupKey: findingBundleUnsignedRequested + ":fleet",
		Ts:       now,
	}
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
		Evidence: integration.Evidence(fmt.Sprintf("worker_id=%q bundles_mode=off", proxyID)),
		DedupKey: findingBundleUnsignedRequested + ":" + proxyID,
		Ts:       now,
	}
}
