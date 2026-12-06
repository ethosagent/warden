package proxy

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ethosagent/warden/internal/config"
	"golang.org/x/net/http2"
)

// h2Origin is a real HTTP/2 origin that counts connections, accepted streams
// (a stream reaches the handler only after its HEADERS frame was read) and the
// connections still open. Each connection has its own http.Server so a test can
// send GOAWAY on one connection alone, the way handleGRPC's expiry does.
type h2Origin struct {
	ln      net.Listener
	conns   atomic.Int64 // accepted
	open    atomic.Int64 // not yet closed
	streams atomic.Int64 // handler invocations
	mu      sync.Mutex
	servers []*http.Server
}

func startH2Origin(t *testing.T) *h2Origin {
	t.Helper()
	// Borrow a serving certificate from a throwaway httptest server.
	tmp := httptest.NewTLSServer(http.NotFoundHandler())
	certs := tmp.TLS.Certificates
	tmp.Close()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: certs, NextProtos: []string{"h2"}})
	if err != nil {
		t.Fatal(err)
	}
	o := &h2Origin{ln: ln}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		o.streams.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		_, _ = io.WriteString(w, "ok")
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			if tc, ok := c.(*tls.Conn); ok && tc.Handshake() != nil {
				_ = c.Close()
				continue
			}
			o.conns.Add(1)
			o.open.Add(1)
			srv := &http.Server{Handler: handler, ReadHeaderTimeout: time.Minute}
			h2s := &http2.Server{}                      //nolint:staticcheck // SA1019: the supported way to own an h2 conn with a custom dialer (#759)
			if http2.ConfigureServer(srv, h2s) != nil { //nolint:staticcheck // SA1019: the supported way to own an h2 conn with a custom dialer (#759)
				_ = c.Close()
				continue
			}
			o.mu.Lock()
			o.servers = append(o.servers, srv)
			o.mu.Unlock()
			go func() {
				defer o.open.Add(-1)
				h2s.ServeConn(c, &http2.ServeConnOpts{BaseConfig: srv, Handler: handler}) //nolint:staticcheck // SA1019: the supported way to own an h2 conn with a custom dialer (#759)
			}()
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		o.mu.Lock()
		defer o.mu.Unlock()
		for _, s := range o.servers {
			_ = s.Close()
		}
	})
	return o
}

// goAway sends GOAWAY on the i-th accepted connection (graceful shutdown).
func (o *h2Origin) goAway(i int) {
	o.mu.Lock()
	srv := o.servers[i]
	o.mu.Unlock()
	go func() { _ = srv.Shutdown(context.Background()) }()
}

// dialLog records every upstream dial a proxy makes through p.dialTLS.
type dialLog struct {
	mu    sync.Mutex
	addrs []string
	snis  []string
	roots []bool
}

func (l *dialLog) count() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.addrs)
}

// newH2UpstreamProxy returns a Proxy whose only live part is the upstream dial
// (what h2Upstream uses): every dial goes to the origin and is logged.
func newH2UpstreamProxy(t *testing.T, o *h2Origin, refuse *atomic.Bool) (*Proxy, *dialLog) {
	t.Helper()
	dl := &dialLog{}
	p := &Proxy{}
	p.dialTLS = func(network, addr string, cfg *tls.Config) (*tls.Conn, error) {
		if refuse != nil && refuse.Load() {
			return nil, &SSRFError{Reason: SSRFReasonBlocked, AddrClass: "private"}
		}
		dl.mu.Lock()
		dl.addrs = append(dl.addrs, addr)
		dl.snis = append(dl.snis, cfg.ServerName)
		dl.roots = append(dl.roots, cfg.RootCAs != nil)
		dl.mu.Unlock()
		if network != "tcp" {
			t.Errorf("dial network = %q, want tcp", network)
		}
		if len(cfg.NextProtos) != 1 || cfg.NextProtos[0] != "h2" {
			t.Errorf("dial NextProtos = %v, want [h2]", cfg.NextProtos)
		}
		return tls.Dial("tcp", o.ln.Addr().String(), &tls.Config{InsecureSkipVerify: true, NextProtos: cfg.NextProtos, ServerName: cfg.ServerName})
	}
	return p, dl
}

// waitCount waits for c to reach want (the origin counts after its handshake).
func waitCount(t *testing.T, what string, c *atomic.Int64, want int64) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for c.Load() != want {
		if time.Now().After(deadline) {
			t.Fatalf("%s = %d, want %d", what, c.Load(), want)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func newReq(t *testing.T, hostport string) *http.Request {
	t.Helper()
	req, err := http.NewRequest("GET", "https://"+hostport+"/x", nil)
	if err != nil {
		t.Fatal(err)
	}
	return req
}

func roundTripOK(t *testing.T, cc *http2.ClientConn, hostport string) { //nolint:staticcheck // SA1019: the supported way to own an h2 conn with a custom dialer (#759)
	t.Helper()
	resp, err := cc.RoundTrip(newReq(t, hostport))
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
}

// A refused dial yields no connection and no reservation, returns the dialer's
// error unwrapped (recordSSRFDeny needs it) and writes nothing.
func TestH2Upstream_DialRefusedReturnsSSRFError(t *testing.T) {
	o := startH2Origin(t)
	var refuse atomic.Bool
	refuse.Store(true)
	p, _ := newH2UpstreamProxy(t, o, &refuse)
	u := newH2Upstream(p, "a.test", 443)
	t.Cleanup(u.close)
	cc, err := u.reserve("a.test:443")
	if cc != nil {
		t.Fatal("reserve returned a conn for a refused dial")
	}
	if _, ok := AsSSRFError(err); !ok {
		t.Fatalf("err = %v, want the unwrapped SSRF error", err)
	}
	if o.conns.Load() != 0 || o.streams.Load() != 0 {
		t.Errorf("origin saw conns=%d streams=%d, want 0/0", o.conns.Load(), o.streams.Load())
	}
	// The refusal is not sticky: the next stream dials again.
	refuse.Store(false)
	cc, err = u.reserve("a.test:443")
	if err != nil {
		t.Fatalf("reserve after the dialer recovered: %v", err)
	}
	roundTripOK(t, cc, "a.test:443")
}

// A reservation that is released writes no HEADERS frame (no handler runs on the
// origin), frees the stream slot, and leaves the conn usable for the next stream.
func TestH2Upstream_ReleaseWritesNothingAndFreesTheSlot(t *testing.T) {
	o := startH2Origin(t)
	p, dl := newH2UpstreamProxy(t, o, nil)
	u := newH2Upstream(p, "a.test", 443)
	t.Cleanup(u.close)

	cc, err := u.reserve("a.test:443")
	if err != nil {
		t.Fatal(err)
	}
	if got := cc.State().StreamsReserved; got != 1 {
		t.Fatalf("StreamsReserved after reserve = %d, want 1", got)
	}
	u.release(cc)
	st := cc.State()
	if st.StreamsReserved != 0 || st.StreamsActive != 0 || st.Closed {
		t.Fatalf("after release: reserved=%d active=%d closed=%v, want 0/0/false", st.StreamsReserved, st.StreamsActive, st.Closed)
	}
	// Give a stray frame time to arrive; none may.
	time.Sleep(100 * time.Millisecond)
	if n := o.streams.Load(); n != 0 {
		t.Fatalf("origin handled %d streams after a released reservation, want 0", n)
	}
	// Same conn serves the next stream.
	cc2, err := u.reserve("a.test:443")
	if err != nil {
		t.Fatal(err)
	}
	if cc2 != cc {
		t.Error("the released conn was not reused")
	}
	roundTripOK(t, cc2, "a.test:443")
	waitCount(t, "origin conns", &o.conns, 1)
	if dl.count() != 1 {
		t.Errorf("dials = %d, want 1", dl.count())
	}
}

// After a GOAWAY the conn takes no new stream: the next reserve dials a fresh
// conn (through the dialer again) and the old one is dropped once it is idle.
func TestH2Upstream_GoAwayRedials(t *testing.T) {
	o := startH2Origin(t)
	p, dl := newH2UpstreamProxy(t, o, nil)
	u := newH2Upstream(p, "a.test", 443)
	t.Cleanup(u.close)

	cc1, err := u.reserve("a.test:443")
	if err != nil {
		t.Fatal(err)
	}
	roundTripOK(t, cc1, "a.test:443")
	o.goAway(0)

	deadline := time.Now().Add(5 * time.Second)
	for cc1.CanTakeNewRequest() {
		if time.Now().After(deadline) {
			t.Fatal("client never saw the GOAWAY")
		}
		time.Sleep(5 * time.Millisecond)
	}
	cc2, err := u.reserve("a.test:443")
	if err != nil {
		t.Fatalf("reserve after GOAWAY: %v", err)
	}
	if cc2 == cc1 {
		t.Fatal("reserve returned the conn that sent GOAWAY")
	}
	roundTripOK(t, cc2, "a.test:443")
	if dl.count() != 2 {
		t.Errorf("dials = %d, want 2 (one per conn)", dl.count())
	}
	u.mu.Lock()
	n := len(u.conns)
	u.mu.Unlock()
	if n != 1 {
		t.Errorf("tracked conns = %d, want 1: the GOAWAY'd idle conn must be dropped", n)
	}
}

// Concurrent streams share one upstream connection: one dial, one conn.
func TestH2Upstream_ConcurrentStreamsShareOneConn(t *testing.T) {
	o := startH2Origin(t)
	p, dl := newH2UpstreamProxy(t, o, nil)
	u := newH2Upstream(p, "a.test", 443)
	t.Cleanup(u.close)

	const n = 24
	var wg sync.WaitGroup
	conns := make(chan *http2.ClientConn, n) //nolint:staticcheck // SA1019: the supported way to own an h2 conn with a custom dialer (#759)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cc, err := u.reserve("a.test:443")
			if err != nil {
				t.Errorf("reserve: %v", err)
				return
			}
			conns <- cc
			resp, err := cc.RoundTrip(newReq(t, "a.test:443"))
			if err != nil {
				t.Errorf("RoundTrip: %v", err)
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}()
	}
	wg.Wait()
	close(conns)
	var first *http2.ClientConn //nolint:staticcheck // SA1019: the supported way to own an h2 conn with a custom dialer (#759)
	for cc := range conns {
		if first == nil {
			first = cc
		} else if cc != first {
			t.Fatal("concurrent streams were spread over several conns")
		}
	}
	waitCount(t, "origin conns", &o.conns, 1)
	if dl.count() != 1 {
		t.Errorf("dials = %d, want 1", dl.count())
	}
	if o.streams.Load() != n {
		t.Errorf("origin streams = %d, want %d", o.streams.Load(), n)
	}
}

// A conn belongs to one destination: two hosts get two conns, each dialed to its
// own host:port with its own SNI; one host's upstream refuses another's stream;
// and two upstreams for the same host (two client connections) never share.
func TestH2Upstream_ConnPerUpstreamKey(t *testing.T) {
	o := startH2Origin(t)
	p, dl := newH2UpstreamProxy(t, o, nil)
	ua := newH2Upstream(p, "a.test", 443)
	ub := newH2Upstream(p, "b.test", 8443)
	ua2 := newH2Upstream(p, "a.test", 443)
	for _, u := range []*h2Upstream{ua, ub, ua2} {
		t.Cleanup(u.close)
	}
	cca, err := ua.reserve("a.test:443")
	if err != nil {
		t.Fatal(err)
	}
	ccb, err := ub.reserve("b.test:8443")
	if err != nil {
		t.Fatal(err)
	}
	cca2, err := ua2.reserve("a.test:443")
	if err != nil {
		t.Fatal(err)
	}
	if cca == ccb || cca == cca2 || ccb == cca2 {
		t.Fatal("a connection was shared across upstreams")
	}
	dl.mu.Lock()
	addrs, snis := strings.Join(dl.addrs, ","), strings.Join(dl.snis, ",")
	dl.mu.Unlock()
	if addrs != "a.test:443,b.test:8443,a.test:443" || snis != "a.test,b.test,a.test" {
		t.Errorf("dialed addrs=%q snis=%q, want each upstream dialed to its own host with its own SNI", addrs, snis)
	}
	// A stream for another destination never rides this upstream's conn.
	for _, host := range []string{"b.test:8443", "a.test:8443", "a.test:80", "evil.test:443"} {
		if cc, err := ua.reserve(host); err == nil || cc != nil {
			t.Errorf("reserve(%q) on an a.test:443 upstream = %v, %v; want refusal", host, cc, err)
		}
	}
	waitCount(t, "origin conns", &o.conns, 3)
}

// close tears down every upstream conn and refuses later streams.
func TestH2Upstream_CloseClosesConns(t *testing.T) {
	o := startH2Origin(t)
	p, _ := newH2UpstreamProxy(t, o, nil)
	u := newH2Upstream(p, "a.test", 443)
	cc, err := u.reserve("a.test:443")
	if err != nil {
		t.Fatal(err)
	}
	roundTripOK(t, cc, "a.test:443")
	u.close()
	if !cc.State().Closed {
		t.Error("conn still open after close")
	}
	deadline := time.Now().Add(5 * time.Second)
	for o.open.Load() != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("origin still has %d open conns after close", o.open.Load())
		}
		time.Sleep(5 * time.Millisecond)
	}
	if _, err := u.reserve("a.test:443"); !errors.Is(err, errH2UpstreamClosed) {
		t.Errorf("reserve after close = %v, want errH2UpstreamClosed", err)
	}
}

// newH2LimitEnv is a proxy with one per-user rate rule (every test user is in eng).
func newH2LimitEnv(t *testing.T, rate string) *idEnv {
	t.Helper()
	return newIDEnvCfg(t, IdentityModeAttribute, limitEdit(config.Policy{UserLimits: []config.UserLimit{engRule(rate)}}, nil))
}

// Through the proxy: a stream the limit denies after its upstream stream is
// reserved writes nothing upstream and gives the reservation back (the next
// stream reuses the same conn: one dial).
func TestUserLimit_H2ChargeDeniedAfterReserveWritesNothing(t *testing.T) {
	e := newH2LimitEnv(t, "1/hour")
	cc := e.h2("")
	hdr := map[string]string{"X-Warden-Identity": "Bearer tok-alice"}
	if st := h2Get(t, cc, hdr); st != http.StatusOK {
		t.Fatalf("first stream = %d, want 200", st)
	}
	for i := 0; i < 3; i++ {
		req, _ := http.NewRequest("GET", "https://"+idHost+"/x", nil)
		req.Header.Set("X-Warden-Identity", "Bearer tok-alice")
		resp, err := cc.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		assertRateLimited(t, resp, 3600)
	}
	e.be.mu.Lock()
	reqs := e.be.reqs
	e.be.mu.Unlock()
	if reqs != 1 {
		t.Errorf("origin handled %d requests, want 1: a stream denied by the limit was written upstream", reqs)
	}
	if d := e.dials.Load(); d != 1 {
		t.Errorf("upstream dials = %d, want 1: a denied stream leaked its reservation or redialed", d)
	}
}

// A refused dial: not charged, not forwarded, budget intact for the next stream.
func TestUserLimit_H2DialRefusedNotChargedNotForwarded(t *testing.T) {
	e := newH2LimitEnv(t, "1/hour")
	inner := e.p.dialTLS
	var refuse atomic.Bool
	refuse.Store(true)
	e.p.dialTLS = func(n, a string, c *tls.Config) (*tls.Conn, error) {
		if refuse.Load() {
			return nil, &SSRFError{Reason: SSRFReasonBlocked, AddrClass: "private"}
		}
		return inner(n, a, c)
	}
	cc := e.h2("")
	hdr := map[string]string{"X-Warden-Identity": "Bearer tok-alice"}
	for i := 0; i < 3; i++ {
		if st := h2Get(t, cc, hdr); st != http.StatusBadGateway {
			t.Fatalf("refused stream %d = %d, want 502", i, st)
		}
	}
	if n := bucketsOf(e); n != 0 {
		t.Errorf("buckets = %d, want 0", n)
	}
	e.be.mu.Lock()
	reqs := e.be.reqs
	e.be.mu.Unlock()
	if reqs != 0 {
		t.Errorf("origin handled %d requests for refused streams, want 0", reqs)
	}
	refuse.Store(false)
	if st := h2Get(t, cc, hdr); st != http.StatusOK {
		t.Errorf("first dialable stream = %d, want 200 (the 1/hour budget is intact)", st)
	}
}

func TestUserLimit_H2ConcurrentStreamsOneUpstreamConn(t *testing.T) {
	e := newH2LimitEnv(t, "1000/hour")
	cc := e.h2("")
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req, _ := http.NewRequest("GET", "https://"+idHost+"/x", nil)
			req.Header.Set("X-Warden-Identity", "Bearer tok-alice")
			resp, err := cc.RoundTrip(req)
			if err != nil {
				t.Error(err)
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Errorf("status = %d, want 200", resp.StatusCode)
			}
		}()
	}
	wg.Wait()
	if d := e.dials.Load(); d != 1 {
		t.Errorf("upstream dials = %d, want 1 for one client connection", d)
	}
}
