package proxy

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"

	"golang.org/x/net/http2"
)

// h2UpstreamIdleTimeout closes an upstream HTTP/2 connection that has carried no
// stream for this long. The next stream dials a fresh one (through the same
// SSRF-safe dialer), so an idle client connection does not pin an upstream one.
const h2UpstreamIdleTimeout = 90 * time.Second

// errH2UpstreamClosed is returned for a stream that arrives after the client
// connection that owns the upstream is gone.
var errH2UpstreamClosed = errors.New("proxy: h2 upstream closed")

// errH2UpstreamUnusable is returned when a freshly dialed upstream connection
// cannot take a stream (it was closed or sent GOAWAY before its first request).
var errH2UpstreamUnusable = errors.New("proxy: h2 upstream cannot take a new stream")

// h2Upstream owns the upstream HTTP/2 connection(s) of ONE client connection
// (#759). handleGRPC builds one per client connection, bound to that
// connection's CONNECT-gated destination (domain:port) and to the TLS config
// upstreamTLSConfig derives for that domain (SNI, UpstreamRootCAs). Nothing is
// pooled across client connections, hosts or TLS configs: a ClientConn is only
// ever used for the destination it was dialed for.
//
// Why it owns the connection instead of letting http2.Transport dial inside
// RoundTrip: the per-user rate limit must be charged after every refusal a
// stream can meet, including an SSRF-refused dial, and before any byte of the
// request is written (the HEADERS frame carries the swapped secrets). So a
// stream goes reserve (dial if needed) -> charge -> ClientConn.RoundTrip. A
// charge that denies releases the reservation without writing anything.
//
// Streams of this client connection multiplex over one upstream connection; a
// further one is dialed only when none can take a stream (GOAWAY, closed, the
// peer's concurrent-stream limit). The dial runs under mu, so concurrent
// streams never dial twice for the same slot.
type h2Upstream struct {
	p      *Proxy
	domain string
	port   int
	key    string // domain:port, the only destination this upstream dials
	// rt only builds ClientConns (NewClientConn); it never dials or pools.
	rt *http2.Transport //nolint:staticcheck // SA1019: the supported way to own an h2 conn with a custom dialer (#759)

	mu     sync.Mutex
	conns  []*http2.ClientConn //nolint:staticcheck // SA1019: the supported way to own an h2 conn with a custom dialer (#759)
	closed bool
}

func newH2Upstream(p *Proxy, domain string, port int) *h2Upstream {
	return &h2Upstream{
		p:      p,
		domain: domain,
		port:   port,
		key:    net.JoinHostPort(domain, strconv.Itoa(port)),
		rt:     &http2.Transport{IdleConnTimeout: h2UpstreamIdleTimeout}, //nolint:staticcheck // SA1019: the supported way to own an h2 conn with a custom dialer (#759)
	}
}

// reserve returns an upstream connection with one stream slot reserved for the
// caller, dialing (through p.dialTLS, so the SSRF checks apply) when none can
// take a stream. A dial error is returned unwrapped so recordSSRFDeny can audit
// it. The caller must follow with RoundTrip on the returned conn or release.
func (u *h2Upstream) reserve(host string) (*http2.ClientConn, error) { //nolint:staticcheck // SA1019: the supported way to own an h2 conn with a custom dialer (#759)
	if host != u.key {
		// Never reuse this destination's connection for another host:port.
		return nil, errH2UpstreamUnusable
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.closed {
		return nil, errH2UpstreamClosed
	}
	u.pruneLocked()
	for _, cc := range u.conns {
		if cc.ReserveNewRequest() {
			return cc, nil
		}
	}
	cc, err := u.dialLocked()
	if err != nil {
		return nil, err
	}
	if !cc.ReserveNewRequest() {
		_ = cc.Close()
		return nil, errH2UpstreamUnusable
	}
	u.conns = append(u.conns, cc)
	return cc, nil
}

// dialLocked dials the destination through the SSRF-safe dialer and wraps the
// conn. The tls.Config comes from upstreamTLSConfig so the assembly-only
// UpstreamRootCAs override applies like on every other upstream TLS dial, plus
// ALPN h2 (required for the upstream to speak HTTP/2).
func (u *h2Upstream) dialLocked() (*http2.ClientConn, error) { //nolint:staticcheck // SA1019: the supported way to own an h2 conn with a custom dialer (#759)
	cfg := u.p.upstreamTLSConfig(u.domain)
	cfg.NextProtos = []string{"h2"}
	tc, err := u.p.dialTLS("tcp", u.key, cfg)
	if err != nil {
		return nil, err
	}
	cc, err := u.rt.NewClientConn(tc) //nolint:staticcheck // SA1019: the supported way to own an h2 conn with a custom dialer (#759)
	if err != nil {
		_ = tc.Close()
		return nil, err
	}
	return cc, nil
}

// pruneLocked drops (and closes) connections that are dead or can take no new
// stream and carry none: after a GOAWAY the conn is kept only until its
// in-flight streams finish.
func (u *h2Upstream) pruneLocked() {
	kept := u.conns[:0]
	for _, cc := range u.conns {
		st := cc.State()
		if st.Closed || (!cc.CanTakeNewRequest() && st.StreamsActive == 0 && st.StreamsReserved == 0) {
			_ = cc.Close()
			continue
		}
		kept = append(kept, cc)
	}
	for i := len(kept); i < len(u.conns); i++ {
		u.conns[i] = nil
	}
	u.conns = kept
}

// release gives back the stream slot reserved on cc without sending anything.
// ClientConn has no public release, and RoundTrip is the only call that
// consumes a reservation, so it is spent on a request the transport rejects
// while encoding its headers (an invalid header name), which happens before a
// stream is created or a frame is written. If the transport ever accepted it,
// the response is dropped and the connection closed rather than risk a
// forward that was never charged.
func (u *h2Upstream) release(cc *http2.ClientConn) { //nolint:staticcheck // SA1019: the supported way to own an h2 conn with a custom dialer (#759)
	req := &http.Request{
		Method: http.MethodGet,
		URL:    &url.URL{Scheme: "https", Host: u.key, Path: "/"},
		Host:   u.key,
		Header: http.Header{"Warden Release": {"x"}}, // space: not a valid header name
	}
	req = req.WithContext(context.Background())
	if resp, err := cc.RoundTrip(req); err == nil {
		if resp.Body != nil {
			_ = resp.Body.Close()
		}
		_ = cc.Close()
	}
}

// close closes every upstream connection and refuses further streams. Called
// when the client connection ends; in-flight streams of it are already gone.
func (u *h2Upstream) close() {
	u.mu.Lock()
	conns := u.conns
	u.conns = nil
	u.closed = true
	u.mu.Unlock()
	for _, cc := range conns {
		_ = cc.Close()
	}
}
