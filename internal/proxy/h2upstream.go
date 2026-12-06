package proxy

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// h2UpstreamIdleTimeout closes an upstream HTTP/2 connection that has carried no
// stream for this long. The next stream dials a fresh one (through the same
// SSRF-safe dialer), so an idle client connection does not pin an upstream one.
const h2UpstreamIdleTimeout = 90 * time.Second

// errH2UpstreamClosed is returned for a stream that arrives after the client
// connection that owns the upstream is gone.
var errH2UpstreamClosed = errors.New("proxy: h2 upstream closed")

// errH2UpstreamUnusable is returned when a stream is for another destination
// than this upstream's, or a freshly dialed conn cannot take a stream.
var errH2UpstreamUnusable = errors.New("proxy: h2 upstream cannot take a new stream")

// h2Upstream owns the upstream HTTP/2 connection(s) of ONE client connection
// (#759). handleGRPC builds one per client connection, bound to that
// connection's CONNECT-gated destination (domain:port) and to the TLS config
// upstreamTLSConfig derives for that domain (SNI, UpstreamRootCAs). Nothing is
// pooled across client connections, hosts or TLS configs: a conn is only ever
// used for the destination it was dialed for.
//
// Why it owns the connection instead of letting a Transport dial inside
// RoundTrip: the per-user rate limit must be charged after every refusal a
// stream can meet, including an SSRF-refused dial, and before any byte of the
// request is written (the HEADERS frame carries the swapped secrets). So a
// stream goes reserve (dial if needed) -> charge -> ClientConn.RoundTrip. A
// charge that denies Releases the reservation without writing anything.
//
// Streams of this client connection multiplex over one upstream connection; a
// further one is dialed only when none can take a stream (GOAWAY, closed, the
// peer's concurrent-stream limit). The dial runs under mu, so concurrent
// streams never dial twice for the same slot.
type h2Upstream struct {
	p      *Proxy
	domain string
	key    string // domain:port, the only destination this upstream dials
	// tr only builds conns (NewClientConn); its pool is never used. Its dialer
	// goes through p.dialTLS, so the SSRF checks apply.
	tr *http.Transport

	mu     sync.Mutex
	conns  []*http.ClientConn
	closed bool
}

func newH2Upstream(p *Proxy, domain string, port int) *h2Upstream {
	return newH2UpstreamIdle(p, domain, port, h2UpstreamIdleTimeout)
}

func newH2UpstreamIdle(p *Proxy, domain string, port int, idle time.Duration) *h2Upstream {
	u := &h2Upstream{p: p, domain: domain, key: net.JoinHostPort(domain, strconv.Itoa(port))}
	var protos http.Protocols
	protos.SetHTTP2(true)
	u.tr = &http.Transport{
		Protocols: &protos,
		// A proxy relays bytes: never add Accept-Encoding or decode the response.
		DisableCompression: true,
		IdleConnTimeout:    idle,
		// The addr the transport derives is ignored: always the CONNECT-gated
		// destination, through the SSRF-safe dialer. The tls.Config comes from
		// upstreamTLSConfig so the assembly-only UpstreamRootCAs override applies
		// like on every other upstream TLS dial, plus ALPN h2.
		DialTLSContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			cfg := p.upstreamTLSConfig(domain)
			cfg.NextProtos = []string{"h2"}
			tc, err := p.dialTLS("tcp", u.key, cfg)
			if err != nil {
				return nil, err
			}
			return tc, nil
		},
	}
	return u
}

// reserve returns an upstream connection with one stream slot reserved for the
// caller, dialing (through p.dialTLS) when none can take a stream. A dial error
// is returned so recordSSRFDeny can audit it (errors.As). The caller must follow
// with RoundTrip on the returned conn or release.
func (u *h2Upstream) reserve(ctx context.Context, host string) (*http.ClientConn, error) {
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
		if cc.Reserve() == nil {
			return cc, nil
		}
	}
	cc, err := u.tr.NewClientConn(ctx, "https", u.key)
	if err != nil {
		return nil, err
	}
	if cc.Reserve() != nil {
		_ = cc.Close()
		return nil, errH2UpstreamUnusable
	}
	u.conns = append(u.conns, cc)
	return cc, nil
}

// pruneLocked drops (and closes) connections that are dead or can take no new
// stream and carry none: after a GOAWAY the conn is kept only until its
// in-flight streams finish.
func (u *h2Upstream) pruneLocked() {
	kept := u.conns[:0]
	for _, cc := range u.conns {
		if cc.Err() != nil || (cc.Available() == 0 && cc.InFlight() == 0) {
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
func (u *h2Upstream) release(cc *http.ClientConn) { cc.Release() }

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
	u.tr.CloseIdleConnections()
}

// h2NeverProcessed reports whether err from ClientConn.RoundTrip means the
// upstream did not process the request, so sending it again on a fresh conn
// cannot duplicate it: the conn was unusable or sent GOAWAY for streams it had
// not started, or the stream was refused (REFUSED_STREAM). These are the same
// cases net/http's own h2 transport retries. Its errors are unexported
// sentinels, so they are matched by their fixed text; the GOAWAY tests fail if
// a toolchain changes it (the retry then stops happening, never misfires).
func h2NeverProcessed(err error) bool {
	if err == nil {
		return false
	}
	m := err.Error()
	return m == "http2: client conn not usable" ||
		m == "http2: Transport received Server's graceful shutdown GOAWAY" ||
		(strings.HasPrefix(m, "stream error: stream ID ") &&
			(strings.HasSuffix(m, "; REFUSED_STREAM") || strings.HasSuffix(m, "; REFUSED_STREAM; received from peer")))
}

// h2RetryBody wraps a request body so forwardH2 knows whether the transport
// consumed any of it, and keeps a body the transport closed unread usable for one retry:
// Close before the first Read is deferred (closeNow closes it for real once
// the retry decision is made).
type h2RetryBody struct {
	rc io.ReadCloser

	mu       sync.Mutex
	read     bool // a byte (or a non-EOF error) came out, or Close ran under a Read
	reading  bool // a Read is in flight
	closeReq bool
}

func (b *h2RetryBody) Read(p []byte) (int, error) {
	b.mu.Lock()
	if b.closeReq {
		// The transport already closed the body (deferred): a Read that starts
		// afterwards must fail like on a closed body, not block on the client.
		b.mu.Unlock()
		return 0, io.ErrClosedPipe
	}
	b.reading = true
	b.mu.Unlock()
	n, err := b.rc.Read(p)
	b.mu.Lock()
	b.reading = false
	// An immediate EOF is the transport probing a request without a body (the
	// h2 server hands a bodyless request a non-nil Body): nothing was consumed,
	// so it can still be replayed. Any byte, or any other error, is not.
	if n > 0 || (err != nil && err != io.EOF) {
		b.read = true
	}
	b.mu.Unlock()
	return n, err
}

// Close defers only while the body is untouched AND no Read is blocked in it.
// A blocked Read (an open, still empty gRPC stream) is unblocked by the
// transport's Close when it aborts the stream; deferring would hang the stream
// until the client sent a byte. Closing under a Read in flight counts as
// consumed: that stream is not retried.
func (b *h2RetryBody) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.read && !b.reading {
		b.closeReq = true
		return nil
	}
	b.read = true
	return b.rc.Close()
}

// unread reports that no byte of the body was consumed.
func (b *h2RetryBody) unread() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return !b.read
}

// rearm makes the body readable again for a retry. Only valid once the failed
// RoundTrip returned: it waits for the stream's goroutines, so no stale Read
// is left to consume the retry's bytes.
func (b *h2RetryBody) rearm() {
	b.mu.Lock()
	b.closeReq = false
	b.mu.Unlock()
}

// closeNow closes the body for real if the transport asked for it.
func (b *h2RetryBody) closeNow() {
	if b == nil {
		return
	}
	b.mu.Lock()
	req := b.closeReq
	b.mu.Unlock()
	if req {
		_ = b.rc.Close()
	}
}
