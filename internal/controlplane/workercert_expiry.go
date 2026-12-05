package controlplane

import (
	"context"
	"fmt"
	"time"

	"github.com/ethosagent/warden/internal/integration"
)

// Worker certificate expiry (W-P2-WCA-06). A worker renews at about 50% of its
// certificate's life, so a certificate with under 25% left means renewals have
// been failing for a while. A minutely sweep over the fleet registry (which
// records each cert-authenticated worker's current NotBefore/NotAfter)
// publishes one worker_cert_expiring Finding per worker per certificate. The
// fleet view flags the worker (certExpiring) from the same rule until it
// authenticates with a renewed certificate: the renewal changes the serial,
// which clears the flag and re-arms the Finding for the new certificate. The
// alert itself is auto-resolved by the pipeline 15 minutes after the publish
// (integration.DefaultResolveTTL), like every one-shot Finding. A Finding
// carries the worker id, serial and times, never key material.
const (
	// findingWorkerCertExpiring is the rule id and the DedupKey prefix.
	findingWorkerCertExpiring = "worker_cert_expiring"
	// workerCertExpiryInterval is how often the sweep runs.
	workerCertExpiryInterval = time.Minute
)

// sweepWorkerCertExpiry publishes a Finding for every worker whose current
// certificate has under 25% of its life left and was not reported yet, and
// returns how many it published. A revoked certificate is skipped: the worker
// is already cut off and a renewal would not help.
func (s *Server) sweepWorkerCertExpiry() int {
	now := s.cfg.Clock.Now()
	due := s.registry.expiringCerts(now, func(serial string) bool {
		if s.certIdx == nil {
			return true
		}
		revoked, _ := s.certIdx.Revoked(serial)
		return !revoked
	})
	for _, e := range due {
		s.publishFinding(workerCertExpiringFinding(e, now))
		s.registry.markCertExpiring(e.proxyID, e.serial)
	}
	return len(due)
}

// workerCertExpiringFinding is the medium Finding for one expiring certificate.
func workerCertExpiringFinding(e expiringCert, now time.Time) integration.Finding {
	left := e.notAfter.Sub(now).Round(time.Minute)
	return integration.Finding{
		RuleID:   findingWorkerCertExpiring,
		Category: "security",
		Severity: integration.SevMedium,
		Subject:  integration.Subject{Tool: "worker_ca"},
		Summary: fmt.Sprintf("Worker %q certificate has under 25%% of its life left (%s): its renewals are failing; see the worker-certs runbook",
			e.proxyID, left),
		Evidence: integration.Evidence(fmt.Sprintf("worker_id=%s serial=%s not_before=%s not_after=%s",
			e.proxyID, e.serial, rfc3339(e.notBefore), rfc3339(e.notAfter))),
		DedupKey: findingWorkerCertExpiring + ":" + e.proxyID + ":" + e.serial,
		Ts:       now,
	}
}

// runWorkerCertExpiry sweeps every workerCertExpiryInterval of the control
// plane's clock until ctx is cancelled, then closes done.
func (s *Server) runWorkerCertExpiry(ctx context.Context, done chan<- struct{}) {
	defer close(done)
	for {
		s.sweepWorkerCertExpiry()
		t := s.cfg.Clock.NewTimer(workerCertExpiryInterval)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C():
		}
	}
}
