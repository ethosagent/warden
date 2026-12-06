package proxy

import (
	"bytes"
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
	"golang.org/x/net/http2/hpack"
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
	// script, set before the first dial, makes the first accepted conn answer
	// its first request with "rst" (RST_STREAM REFUSED_STREAM) or "goaway"
	// (GOAWAY, last stream 0, NO_ERROR) instead of serving it.
	script atomic.Pointer[string]
}

// h2OneConnListener yields one conn, then blocks until closed.
type h2OneConnListener struct {
	ch   chan net.Conn
	done chan struct{}
	once sync.Once
	addr net.Addr
}

func (l *h2OneConnListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}
func (l *h2OneConnListener) Close() error   { l.once.Do(func() { close(l.done) }); return nil }
func (l *h2OneConnListener) Addr() net.Addr { return l.addr }

func startH2Origin(t *testing.T) *h2Origin {
	t.Helper()
	// Borrow a serving certificate from a throwaway httptest server.
	tmp := httptest.NewTLSServer(http.NotFoundHandler())
	certs := tmp.TLS.Certificates
	tmp.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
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
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			tc := tls.Server(raw, &tls.Config{Certificates: certs, NextProtos: []string{"h2"}})
			if tc.Handshake() != nil {
				_ = raw.Close()
				continue
			}
			if mode := o.script.Swap(nil); mode != nil {
				o.conns.Add(1)
				go serveScripted(o, tc, *mode)
				continue
			}
			o.conns.Add(1)
			o.open.Add(1)
			var protos http.Protocols
			protos.SetHTTP2(true)
			one := &h2OneConnListener{ch: make(chan net.Conn, 1), done: make(chan struct{}), addr: ln.Addr()}
			one.ch <- tc
			srv := &http.Server{Handler: handler, Protocols: &protos, ReadHeaderTimeout: time.Minute,
				ConnState: func(_ net.Conn, st http.ConnState) {
					if st == http.StateClosed {
						o.open.Add(-1)
						_ = one.Close()
					}
				}}
			o.mu.Lock()
			o.servers = append(o.servers, srv)
			o.mu.Unlock()
			go func() { _ = srv.Serve(one) }()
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

// serveScripted speaks just enough HTTP/2 to refuse the first request after its
// HEADERS arrived: RST_STREAM(REFUSED_STREAM) or GOAWAY(last stream 0, NO_ERROR).
// Either way the request was not processed, so a retry on another conn is safe.
func serveScripted(o *h2Origin, tc *tls.Conn, mode string) {
	defer func() { _ = tc.Close() }()
	if _, err := io.ReadFull(tc, make([]byte, len(http2.ClientPreface))); err != nil {
		return
	}
	fr := http2.NewFramer(tc, tc)
	if fr.WriteSettings() != nil {
		return
	}
	refused := false
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			return
		}
		switch f := f.(type) {
		case *http2.SettingsFrame:
			if !f.IsAck() && fr.WriteSettingsAck() != nil {
				return
			}
		case *http2.DataFrame:
			if mode == "rstdata" && !refused {
				refused = true
				_ = fr.WriteRSTStream(f.StreamID, http2.ErrCodeRefusedStream)
			}
		case *http2.HeadersFrame:
			switch {
			case mode == "rstdata" && !refused:
				// refuse on the first DATA frame instead: the body was partly sent
			case !refused && mode == "rst":
				refused = true
				_ = fr.WriteRSTStream(f.StreamID, http2.ErrCodeRefusedStream)
			case !refused:
				refused = true
				_ = fr.WriteGoAway(0, http2.ErrCodeNo, nil)
			default: // a later stream (the retry on this conn) is served: 200, no body
				o.streams.Add(1)
				var hb bytes.Buffer
				_ = hpack.NewEncoder(&hb).WriteField(hpack.HeaderField{Name: ":status", Value: "200"})
				_ = fr.WriteHeaders(http2.HeadersFrameParam{StreamID: f.StreamID, BlockFragment: hb.Bytes(), EndStream: true, EndHeaders: true})
			}
		}
	}
}

// goAway sends GOAWAY on the i-th accepted connection (graceful shutdown).
func (o *h2Origin) goAway(i int) {
	o.mu.Lock()
	srv := o.servers[i]
	o.mu.Unlock()
	go func() { _ = srv.Shutdown(context.Background()) }()
}

// countConn counts the bytes the client wrote to the origin.
type countConn struct {
	net.Conn
	n *atomic.Int64
}

func (c countConn) Write(b []byte) (int, error) {
	c.n.Add(int64(len(b)))
	return c.Conn.Write(b)
}

// dialLog records every upstream dial a proxy makes through p.dialTLS.
type dialLog struct {
	mu      sync.Mutex
	addrs   []string
	snis    []string
	written atomic.Int64 // bytes written by every dialed conn
}

func (l *dialLog) count() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.addrs)
}

// dialOrigin is a p.dialTLS that dials the origin and logs the dial.
func dialOrigin(t *testing.T, o *h2Origin, dl *dialLog, refuse *atomic.Bool) func(string, string, *tls.Config) (*tls.Conn, error) {
	return func(network, addr string, cfg *tls.Config) (*tls.Conn, error) {
		if refuse != nil && refuse.Load() {
			return nil, &SSRFError{Reason: SSRFReasonBlocked, AddrClass: "private"}
		}
		dl.mu.Lock()
		dl.addrs = append(dl.addrs, addr)
		dl.snis = append(dl.snis, cfg.ServerName)
		dl.mu.Unlock()
		if network != "tcp" {
			t.Errorf("dial network = %q, want tcp", network)
		}
		if len(cfg.NextProtos) != 1 || cfg.NextProtos[0] != "h2" {
			t.Errorf("dial NextProtos = %v, want [h2]", cfg.NextProtos)
		}
		raw, err := net.Dial("tcp", o.ln.Addr().String())
		if err != nil {
			return nil, err
		}
		tc := tls.Client(countConn{Conn: raw, n: &dl.written}, &tls.Config{InsecureSkipVerify: true, NextProtos: cfg.NextProtos, ServerName: cfg.ServerName})
		if err := tc.Handshake(); err != nil {
			_ = raw.Close()
			return nil, err
		}
		return tc, nil
	}
}

// newH2UpstreamProxy returns a Proxy whose only live part is the upstream dial
// (what h2Upstream uses): every dial goes to the origin and is logged.
func newH2UpstreamProxy(t *testing.T, o *h2Origin, refuse *atomic.Bool) (*Proxy, *dialLog) {
	t.Helper()
	dl := &dialLog{}
	p := &Proxy{}
	p.dialTLS = dialOrigin(t, o, dl, refuse)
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

func roundTripOK(t *testing.T, cc *http.ClientConn, hostport string) {
	t.Helper()
	resp, err := cc.RoundTrip(newReq(t, hostport))
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.ProtoMajor != 2 {
		t.Fatalf("status = %d proto = %s, want 200 over HTTP/2", resp.StatusCode, resp.Proto)
	}
}

// waitGone waits until cc can take no more streams (the origin's GOAWAY and
// close were seen).
func waitGone(t *testing.T, cc *http.ClientConn) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for cc.Err() == nil && cc.Available() > 0 {
		if time.Now().After(deadline) {
			t.Fatal("client never saw the GOAWAY")
		}
		time.Sleep(5 * time.Millisecond)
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
	cc, err := u.reserve(context.Background(), "a.test:443")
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
	cc, err = u.reserve(context.Background(), "a.test:443")
	if err != nil {
		t.Fatalf("reserve after the dialer recovered: %v", err)
	}
	roundTripOK(t, cc, "a.test:443")
}

// A released reservation writes nothing to the origin (no bytes at all, so no
// HEADERS frame), frees the stream slot, and leaves the conn usable.
func TestH2Upstream_ReleaseWritesNothingAndFreesTheSlot(t *testing.T) {
	o := startH2Origin(t)
	p, dl := newH2UpstreamProxy(t, o, nil)
	u := newH2Upstream(p, "a.test", 443)
	t.Cleanup(u.close)

	cc, err := u.reserve(context.Background(), "a.test:443")
	if err != nil {
		t.Fatal(err)
	}
	roundTripOK(t, cc, "a.test:443") // connection setup (preface, SETTINGS, acks) is done
	written := dl.written.Load()

	cc2, err := u.reserve(context.Background(), "a.test:443")
	if err != nil {
		t.Fatal(err)
	}
	if cc2 != cc || cc.InFlight() != 1 {
		t.Fatalf("same conn = %v, InFlight = %d, want true/1 while reserved", cc2 == cc, cc.InFlight())
	}
	u.release(cc2)
	if got := cc.InFlight(); got != 0 {
		t.Fatalf("InFlight after release = %d, want 0", got)
	}
	if got := dl.written.Load(); got != written {
		t.Fatalf("reserve+release wrote %d bytes to the origin, want 0", got-written)
	}
	if n := o.streams.Load(); n != 1 {
		t.Fatalf("origin handled %d streams, want 1", n)
	}
	roundTripOK(t, cc, "a.test:443")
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

	cc1, err := u.reserve(context.Background(), "a.test:443")
	if err != nil {
		t.Fatal(err)
	}
	roundTripOK(t, cc1, "a.test:443")
	o.goAway(0)

	waitGone(t, cc1)
	cc2, err := u.reserve(context.Background(), "a.test:443")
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
	conns := make(chan *http.ClientConn, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cc, err := u.reserve(context.Background(), "a.test:443")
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
	var first *http.ClientConn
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
	cca, err := ua.reserve(context.Background(), "a.test:443")
	if err != nil {
		t.Fatal(err)
	}
	ccb, err := ub.reserve(context.Background(), "b.test:8443")
	if err != nil {
		t.Fatal(err)
	}
	cca2, err := ua2.reserve(context.Background(), "a.test:443")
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
		if cc, err := ua.reserve(context.Background(), host); err == nil || cc != nil {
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
	cc, err := u.reserve(context.Background(), "a.test:443")
	if err != nil {
		t.Fatal(err)
	}
	roundTripOK(t, cc, "a.test:443")
	u.close()
	if cc.Err() == nil {
		t.Error("conn still open after close")
	}
	deadline := time.Now().Add(5 * time.Second)
	for o.open.Load() != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("origin still has %d open conns after close", o.open.Load())
		}
		time.Sleep(5 * time.Millisecond)
	}
	if _, err := u.reserve(context.Background(), "a.test:443"); !errors.Is(err, errH2UpstreamClosed) {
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

// An idle upstream conn closes after the idle timeout and the next stream dials
// a fresh one.
func TestH2Upstream_IdleConnClosed(t *testing.T) {
	o := startH2Origin(t)
	p, dl := newH2UpstreamProxy(t, o, nil)
	u := newH2UpstreamIdle(p, "a.test", 443, 100*time.Millisecond)
	t.Cleanup(u.close)
	cc, err := u.reserve(context.Background(), "a.test:443")
	if err != nil {
		t.Fatal(err)
	}
	roundTripOK(t, cc, "a.test:443")
	waitCount(t, "open origin conns after the idle timeout", &o.open, 0)
	cc2, err := u.reserve(context.Background(), "a.test:443")
	if err != nil {
		t.Fatal(err)
	}
	if cc2 == cc {
		t.Fatal("reserve reused the idle-closed conn")
	}
	roundTripOK(t, cc2, "a.test:443")
	if dl.count() != 2 {
		t.Errorf("dials = %d, want 2", dl.count())
	}
}

// A stream's context only bounds its own dial: cancelling it afterwards leaves
// the conn serving other streams.
func TestH2Upstream_StreamCtxDoesNotOwnTheConn(t *testing.T) {
	o := startH2Origin(t)
	p, dl := newH2UpstreamProxy(t, o, nil)
	u := newH2Upstream(p, "a.test", 443)
	t.Cleanup(u.close)
	ctx, cancel := context.WithCancel(context.Background())
	cc, err := u.reserve(ctx, "a.test:443")
	if err != nil {
		t.Fatal(err)
	}
	u.release(cc)
	cancel()
	cc2, err := u.reserve(context.Background(), "a.test:443")
	if err != nil {
		t.Fatal(err)
	}
	if cc2 != cc {
		t.Fatal("conn dialed under a cancelled stream context was not reused")
	}
	roundTripOK(t, cc2, "a.test:443")
	if dl.count() != 1 {
		t.Errorf("dials = %d, want 1", dl.count())
	}
}

// h2NeverProcessed accepts only the errors where the upstream cannot have run
// the request; the body wrapper tracks whether any of it was read.
func TestH2Upstream_RetryDecision(t *testing.T) {
	for _, tc := range []struct {
		err  string
		want bool
	}{
		{"http2: client conn not usable", true},
		{"http2: Transport received Server's graceful shutdown GOAWAY", true},
		{"stream error: stream ID 7; REFUSED_STREAM", true},
		{"stream error: stream ID 7; REFUSED_STREAM; received from peer", true},
		{"stream error: stream ID 7; PROTOCOL_ERROR; received from peer", false},
		{"stream error: stream ID 7; INTERNAL_ERROR", false},
		{"http2: client conn is closed", false},
		{"EOF", false},
		{"context canceled", false},
	} {
		if got := h2NeverProcessed(errors.New(tc.err)); got != tc.want {
			t.Errorf("h2NeverProcessed(%q) = %v, want %v", tc.err, got, tc.want)
		}
	}
	if h2NeverProcessed(nil) {
		t.Error("h2NeverProcessed(nil) = true")
	}
	rb := &h2RetryBody{rc: io.NopCloser(strings.NewReader("abc"))}
	if !rb.unread() {
		t.Fatal("fresh body reported read")
	}
	_ = rb.Close() // transport closed it unread: deferred, still readable
	if b, err := io.ReadAll(rb.rc); err != nil || string(b) != "abc" {
		t.Fatalf("deferred close broke the body: %q %v", b, err)
	}
	empty := &h2RetryBody{rc: io.NopCloser(strings.NewReader(""))}
	if n, err := empty.Read(make([]byte, 1)); n != 0 || err != io.EOF || !empty.unread() {
		t.Fatalf("probing an empty body: n=%d err=%v unread=%v, want 0/EOF/true", n, err, empty.unread())
	}
	rb2 := &h2RetryBody{rc: io.NopCloser(strings.NewReader("abc"))}
	_, _ = rb2.Read(make([]byte, 1))
	if rb2.unread() {
		t.Fatal("a body that was read reports unread: a retry would resend a partial body")
	}
}

// GOAWAY between the stream reservation and the send (the window includes the
// charge): the stream is retried once on a fresh conn, charged exactly once, and
// the origin sees exactly one request. A body already read is never retried
// (TestH2Upstream_RetryDecision).
func TestUserLimit_H2GoAwayBetweenReserveAndSendRetriesOnce(t *testing.T) {
	for _, tc := range []struct {
		name, method, body string
	}{
		{"bodyless", "GET", ""},
		{"unread_body", "POST", "payload"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newH2LimitEnv(t, "3/hour")
			o := startH2Origin(t)
			dl := &dialLog{}
			e.p.dialTLS = dialOrigin(t, o, dl, nil)
			var armed, once atomic.Bool
			e.p.h2AfterReserve = func(cc *http.ClientConn) {
				if armed.Load() && once.CompareAndSwap(false, true) {
					o.goAway(0)
					waitGone(t, cc)
				}
			}
			cc := e.h2("")
			do := func() int {
				var body io.Reader
				if tc.body != "" {
					body = strings.NewReader(tc.body)
				}
				req, _ := http.NewRequest(tc.method, "https://"+idHost+"/x", body)
				req.Header.Set("X-Warden-Identity", "Bearer tok-alice")
				resp, err := cc.RoundTrip(req)
				if err != nil {
					t.Fatal(err)
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				return resp.StatusCode
			}
			// Warm-up: the first conn is established and idle, so the origin's
			// graceful shutdown sends GOAWAY and closes it at once.
			if st := do(); st != http.StatusOK {
				t.Fatalf("warm-up stream = %d, want 200", st)
			}
			armed.Store(true)
			if st := do(); st != http.StatusOK {
				t.Fatalf("stream hit by GOAWAY = %d, want 200 via the retry", st)
			}
			if n := o.streams.Load(); n != 2 {
				t.Errorf("origin handled %d requests, want exactly 2 (warm-up + the retried one, once)", n)
			}
			if dl.count() != 2 {
				t.Errorf("dials = %d, want 2 (the GOAWAY'd conn and its replacement)", dl.count())
			}
			// 3/hour: warm-up and the retried stream cost one charge each, so
			// exactly one more is allowed.
			if st := do(); st != http.StatusOK {
				t.Errorf("second stream = %d, want 200 (the retry must not charge twice)", st)
			}
			req, _ := http.NewRequest(tc.method, "https://"+idHost+"/x", nil)
			req.Header.Set("X-Warden-Identity", "Bearer tok-alice")
			resp, err := cc.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			assertRateLimited(t, resp, 3600)
		})
	}
}

// The origin refuses the stream after the HEADERS frame was sent (a peer
// RST_STREAM REFUSED_STREAM, or a graceful-shutdown GOAWAY below the stream id):
// it did not process the request, so a bodyless request is retried once on a
// fresh conn, charged once, and the origin handles it exactly once.
func TestUserLimit_H2RefusedAfterHeadersRetriesOnce(t *testing.T) {
	for _, mode := range []string{"rst", "goaway"} {
		t.Run(mode, func(t *testing.T) {
			e := newH2LimitEnv(t, "2/hour")
			o := startH2Origin(t)
			m := mode
			o.script.Store(&m)
			dl := &dialLog{}
			e.p.dialTLS = dialOrigin(t, o, dl, nil)
			cc := e.h2("")
			do := func() *http.Response {
				req, _ := http.NewRequest("GET", "https://"+idHost+"/x", nil)
				req.Header.Set("X-Warden-Identity", "Bearer tok-alice")
				resp, err := cc.RoundTrip(req)
				if err != nil {
					t.Fatal(err)
				}
				return resp
			}
			resp := do()
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("refused stream = %d, want 200 via the retry", resp.StatusCode)
			}
			if n := o.streams.Load(); n != 1 {
				t.Errorf("origin processed %d requests, want exactly 1", n)
			}
			// rst leaves the conn healthy (retried on it); goaway forces a redial.
			if want := map[string]int{"rst": 1, "goaway": 2}[mode]; dl.count() != want {
				t.Errorf("dials = %d, want %d", dl.count(), want)
			}
			// 2/hour: the retried stream cost one charge, one more is allowed.
			resp = do()
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Errorf("second stream = %d, want 200 (the retry must not charge twice)", resp.StatusCode)
			}
			assertRateLimited(t, do(), 3600)
		})
	}
}

// A refused stream whose request body is open and empty (a gRPC call waiting
// for the client's first message), or was partly sent, is answered 502 promptly
// and not retried: the transport's Close must unblock the blocked body Read
// (a deferred Close would hang the stream), and a consumed body cannot be replayed.
func TestUserLimit_H2RefusedStreamWithLiveBodyIsNotRetried(t *testing.T) {
	for _, tc := range []struct{ name, mode, send string }{
		{"open_empty_body", "rst", ""},
		{"partly_sent_body", "rstdata", "x"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newH2LimitEnv(t, "5/hour")
			o := startH2Origin(t)
			m := tc.mode
			o.script.Store(&m)
			e.p.dialTLS = dialOrigin(t, o, &dialLog{}, nil)
			cc := e.h2("")
			pr, pw := io.Pipe()
			t.Cleanup(func() { _ = pw.Close() })
			req, _ := http.NewRequest("POST", "https://"+idHost+"/svc/Method", pr)
			req.Header.Set("Content-Type", "application/grpc")
			req.Header.Set("X-Warden-Identity", "Bearer tok-alice")
			if tc.send != "" {
				go func() { _, _ = pw.Write([]byte(tc.send)) }()
			}
			type result struct {
				status int
				err    error
			}
			done := make(chan result, 1)
			go func() {
				resp, err := cc.RoundTrip(req)
				if err != nil {
					done <- result{err: err}
					return
				}
				_ = resp.Body.Close()
				done <- result{status: resp.StatusCode}
			}()
			select {
			case r := <-done:
				// The refusal usually lands while the body Read is blocked (502, no
				// retry). If it lands before the transport's first Read, the body is
				// untouched and the one retry is legitimate (200 from the scripted
				// conn, which serves later streams): either way, never a hang.
				okRetry := tc.send == "" && r.status == http.StatusOK
				if r.err != nil || (r.status != http.StatusBadGateway && !okRetry) {
					t.Fatalf("refused stream = %d, %v; want 502", r.status, r.err)
				}
				if r.status == http.StatusOK {
					// The legitimate retry: the origin processed it exactly once.
					if n := o.streams.Load(); n != 1 {
						t.Errorf("retried stream: origin processed %d requests, want exactly 1", n)
					}
					return
				}
			case <-time.After(5 * time.Second):
				t.Fatal("refused stream with a live request body was never answered")
			}
			if n := o.streams.Load(); n != 0 {
				t.Errorf("origin processed %d requests, want 0 (no retry)", n)
			}
		})
	}
}
