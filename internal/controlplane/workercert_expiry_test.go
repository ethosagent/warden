package controlplane

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

// expiringView returns the fleet view's row for the worker.
func expiringView(t *testing.T, c *certEnv, id string) (expiring bool, notAfter string) {
	t.Helper()
	for _, v := range c.srv.registry.Views() {
		if v.ProxyID == id {
			return v.CertExpiring, v.CertNotAfter
		}
	}
	t.Fatalf("no fleet row for %s", id)
	return false, ""
}

// TestWorkerCertExpiringFinding: a worker whose renewals keep failing raises
// worker_cert_expiring once, at 75% of its certificate's life, and the fleet
// view flags it; after a successful renewal the flag clears, and the new
// certificate raises its own Finding at 75% of its life.
func TestWorkerCertExpiringFinding(t *testing.T) {
	c := newCertEnv(t)
	pub := &recFindings{}
	c.srv.findings = pub
	w := c.issue(t, "worker-1")
	life := w.cert.NotAfter.Sub(w.cert.NotBefore)
	at75 := w.cert.NotBefore.Add(life * 3 / 4)
	touch := func(cert workerCert) {
		t.Helper()
		if rec := c.do(http.MethodGet, "/policy", cert.cert, "", ""); rec.Code != http.StatusOK {
			t.Fatalf("/policy = %d %s", rec.Code, rec.Body.String())
		}
	}

	// Renewals keep failing: the worker just keeps presenting the same cert.
	c.clk.Advance(at75.Add(-time.Minute).Sub(c.clk.Now()))
	touch(w)
	if n := c.srv.sweepWorkerCertExpiry(); n != 0 || len(pub.byRule(findingWorkerCertExpiring)) != 0 {
		t.Fatalf("1 minute before 75%% of life: swept %d, findings %v", n, pub.byRule(findingWorkerCertExpiring))
	}
	if exp, _ := expiringView(t, c, "worker-1"); exp {
		t.Fatal("fleet view flags the cert as expiring before 75% of its life")
	}

	c.clk.Advance(2 * time.Minute)
	touch(w)
	if n := c.srv.sweepWorkerCertExpiry(); n != 1 {
		t.Fatalf("at 75%% of life: swept %d, want 1", n)
	}
	got := pub.byRule(findingWorkerCertExpiring)
	if len(got) != 1 || got[0].DedupKey != "worker_cert_expiring:worker-1:"+w.serial() ||
		!strings.Contains(string(got[0].Evidence), "serial="+w.serial()) {
		t.Fatalf("findings = %+v", got)
	}
	if exp, na := expiringView(t, c, "worker-1"); !exp || na != w.cert.NotAfter.UTC().Format(time.RFC3339) {
		t.Fatalf("fleet view: expiring=%v notAfter=%q", exp, na)
	}

	// Once per worker per cert: later sweeps stay quiet while renewal still fails.
	c.clk.Advance(time.Hour)
	touch(w)
	if n := c.srv.sweepWorkerCertExpiry(); n != 0 || len(pub.byRule(findingWorkerCertExpiring)) != 1 {
		t.Fatalf("second sweep: swept %d, findings %d, want a single Finding", n, len(pub.byRule(findingWorkerCertExpiring)))
	}

	// A renewal succeeds: the new cert authenticates and the flag clears.
	rep := c.renew(t, w.cert)
	if rep.status != http.StatusCreated {
		t.Fatalf("renew = %d %s", rep.status, rep.body)
	}
	touch(rep.key)
	if exp, _ := expiringView(t, c, "worker-1"); exp {
		t.Fatal("fleet view still flags the worker after a successful renewal")
	}
	if n := c.srv.sweepWorkerCertExpiry(); n != 0 {
		t.Fatalf("sweep after renewal published %d", n)
	}

	// The renewed certificate is a new cert: it raises its own Finding at 75%.
	nlife := rep.cert.NotAfter.Sub(rep.cert.NotBefore)
	c.clk.Advance(rep.cert.NotBefore.Add(nlife * 3 / 4).Add(time.Minute).Sub(c.clk.Now()))
	touch(rep.key)
	if n := c.srv.sweepWorkerCertExpiry(); n != 1 {
		t.Fatalf("renewed cert at 75%%: swept %d, want 1", n)
	}
	if got := pub.byRule(findingWorkerCertExpiring); len(got) != 2 || got[1].DedupKey != "worker_cert_expiring:worker-1:"+rep.out.Serial {
		t.Fatalf("findings = %+v", got)
	}
}

// TestWorkerCertExpiringSkipsRevoked: a revoked certificate raises nothing.
func TestWorkerCertExpiringSkipsRevoked(t *testing.T) {
	c := newCertEnv(t)
	pub := &recFindings{}
	c.srv.findings = pub
	w := c.issue(t, "worker-1")
	if rec := c.do(http.MethodGet, "/policy", w.cert, "", ""); rec.Code != http.StatusOK {
		t.Fatalf("/policy = %d", rec.Code)
	}
	if _, err := c.srv.cfg.WorkerCerts.RevokeWorker(t.Context(), "worker-1", "test", "test"); err != nil {
		t.Fatal(err)
	}
	if err := c.srv.certIdx.Rebuild(t.Context()); err != nil {
		t.Fatal(err)
	}
	c.clk.Advance(20 * time.Hour)
	if n := c.srv.sweepWorkerCertExpiry(); n != 0 {
		t.Fatalf("revoked cert swept %d", n)
	}
}

// TestWorkerCertExpiryLoop: the loop sweeps at start and then every minute of
// the control plane's clock, so a worker crossing 75% of its life is reported
// without any request, and the loop stops on cancel.
func TestWorkerCertExpiryLoop(t *testing.T) {
	c := newCertEnv(t)
	pub := &recFindings{}
	c.srv.findings = pub
	w := c.issue(t, "worker-1")
	if rec := c.do(http.MethodGet, "/policy", w.cert, "", ""); rec.Code != http.StatusOK {
		t.Fatalf("/policy = %d", rec.Code)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go c.srv.runWorkerCertExpiry(ctx, done)
	waitFor := func(desc string, cond func() bool) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for !cond() {
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for %s", desc)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	waitFor("the sweep timer", func() bool { return c.clk.PendingTimers() > 0 })
	if len(pub.byRule(findingWorkerCertExpiring)) != 0 {
		t.Fatal("a fresh cert raised a Finding")
	}
	life := w.cert.NotAfter.Sub(w.cert.NotBefore)
	until := w.cert.NotBefore.Add(life * 3 / 4).Add(time.Second)
	// Jump past 75% of the cert's life while the worker is silent (nothing is
	// reported), then keep it connected: a sweep finds it recently seen.
	c.clk.Advance(until.Sub(c.clk.Now()))
	waitFor("the Finding at 75% of life", func() bool {
		c.do(http.MethodGet, "/policy", w.cert, "", "")
		c.clk.Advance(30 * time.Second)
		time.Sleep(5 * time.Millisecond)
		return len(pub.byRule(findingWorkerCertExpiring)) == 1
	})
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the loop did not stop on cancel")
	}
}

// TestWorkerCertExpiringSkipsSilentWorker: a worker that went silent before 75%
// of its cert's life (stopped or scaled down) raises nothing; when it comes back
// presenting the old cert past 75%, the next sweep raises the Finding.
func TestWorkerCertExpiringSkipsSilentWorker(t *testing.T) {
	c := newCertEnv(t)
	pub := &recFindings{}
	c.srv.findings = pub
	w := c.issue(t, "worker-1")
	touch := func() {
		t.Helper()
		if rec := c.do(http.MethodGet, "/policy", w.cert, "", ""); rec.Code != http.StatusOK {
			t.Fatalf("/policy = %d %s", rec.Code, rec.Body.String())
		}
	}
	touch()
	life := w.cert.NotAfter.Sub(w.cert.NotBefore)
	c.clk.Advance(w.cert.NotBefore.Add(life * 3 / 4).Add(time.Minute).Sub(c.clk.Now()))
	if n := c.srv.sweepWorkerCertExpiry(); n != 0 || len(pub.byRule(findingWorkerCertExpiring)) != 0 {
		t.Fatalf("silent worker: swept %d, findings %v", n, pub.byRule(findingWorkerCertExpiring))
	}
	touch()
	if n := c.srv.sweepWorkerCertExpiry(); n != 1 || len(pub.byRule(findingWorkerCertExpiring)) != 1 {
		t.Fatalf("reconnected worker: swept %d, findings %d, want 1", n, len(pub.byRule(findingWorkerCertExpiring)))
	}
}
