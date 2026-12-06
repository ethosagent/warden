package proxy

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/http2"
)

// flushWriter wraps an io.Writer and flushes after every Write, so gRPC
// streaming frames (which arrive incrementally and must reach the client
// promptly) are not buffered by the HTTP/2 server's write path.
type flushWriter struct {
	w io.Writer
	f http.Flusher
}

func (fw *flushWriter) Write(b []byte) (int, error) {
	n, err := fw.w.Write(b)
	if fw.f != nil {
		fw.f.Flush()
	}
	return n, err
}

// handleGRPC terminates HTTP/2 on the (already TLS-terminated) client
// connection and reverse-proxies each stream upstream over HTTP/2. Each stream
// runs the shared request-stage pipeline (see serveGRPCStream), so it gets the
// same controls as an HTTP/1.1 request, including the per-request judge when
// deferJudge (a NoMatch destination).
//
// One h2Upstream is built per client connection so all of that connection's
// streams multiplex over a single upstream HTTP/2 connection (see h2upstream.go).
func (p *Proxy) handleGRPC(clientConn net.Conn, domain string, port int, d deferred, ci connIdentity) {
	// The upstream h2 connection is owned here, not by an http2.Transport that
	// dials inside RoundTrip: forwardH2 must reserve a stream (dialing through the
	// SSRF-safe dialer) before it charges the per-user limit (#759).
	rt := newH2Upstream(p, domain, port)
	defer rt.close()

	sess := p.sessions.newSession("http2", domain, port, true, clientConn)
	sess.bindForRequests(ci)
	defer sess.release()

	// A per-connection http.Server exists only to deliver GOAWAY: its Shutdown
	// runs the h2 server's graceful shutdown for this connection alone (ConfigureServer
	// registers it), which sends GOAWAY, lets in-flight streams finish and then
	// ends ServeConn. The expiry loop calls it at the token's exp (expiry.go).
	h2srv := &http2.Server{}
	shutdown := &http.Server{ReadHeaderTimeout: time.Minute}
	if http2.ConfigureServer(shutdown, h2srv) == nil {
		sess.setGraceful(func() { go func() { _ = shutdown.Shutdown(context.Background()) }() })
	}
	p.armExpiry(sess, ci, false)

	// ServeConn blocks until the client connection closes and dispatches each
	// HTTP/2 stream concurrently to the handler.
	h2srv.ServeConn(clientConn, &http2.ServeConnOpts{
		BaseConfig: shutdown,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p.serveGRPCStream(w, r, rt, domain, port, d, ci, sess)
		}),
	})
}

// serveGRPCStream handles a single HTTP/2 stream by running it through the SAME
// runRequestStages pipeline as an HTTP/1.1 request (#388): host recheck, the #371
// method/path constraints (still the first policy decision, before any swap or
// upstream write), judge, MCP scan, DLP, secret swap, transforms, forward, and
// response scan. Only the client-leg framing (h2Sink) and the upstream hop
// (forwardH2) differ; a stage added to the pipeline applies to both protocols.
//
// proto is "grpc" when the Content-Type marks a gRPC call, else "http2". A gRPC
// body is never swapped (protobuf field swap is out of scope: credentials ride
// metadata, which is). With a placeholder in scope for the destination it is
// inspected message by message (guardGRPCBody, #418) and relayed as the
// messages arrive; DLP records it partial, exactly how h1 treats a non-text
// body. The scope's quiescence-tracker slot is entered/exited by the shared
// pipeline (runRequestStages), so an h2 stream is tracked exactly like an h1
// request: one unit from stream start until its terminal bookkeeping.
func (p *Proxy) serveGRPCStream(w http.ResponseWriter, r *http.Request, rt *h2Upstream, domain string, port int, d deferred, ci connIdentity, sess *session) {
	isGRPC := strings.HasPrefix(r.Header.Get("Content-Type"), "application/grpc")
	proto := "http2"
	path := PathH2
	if isGRPC {
		proto = "grpc"
		path = PathGRPC
	}
	p.reach(path)

	// A cut already matched this session (the registry sets closing before the
	// closers run, after onCut wrote the deny event): a stream opened in that
	// window must not be forwarded or recorded allowed. Reset it, exactly as
	// the HTTP/1 path drops a request that arrives on a closing session.
	if sess.isClosing() {
		_ = r.Body.Close()
		panic(http.ErrAbortHandler)
	}

	s := &requestScope{
		out:        h2Sink{w: w},
		rt:         rt,
		proto:      proto,
		streamBody: isGRPC,
		domain:     domain,
		port:       port,
		deferred:   d,
		req:        r,
		reqStart:   time.Now(),
		gw:         p.mcpGateway(),
		liveJudge:  p.judge(),
		ci:         ci,
		sess:       sess,
	}
	defer s.cleanup()
	if isGRPC {
		p.guardGRPCBody(s)
	}
	_ = p.runRequestStages(s)
	if ref, ok := s.grpcGuard.Refusal(); ok && !s.grpcGuard.markAnswered() {
		// The refusal came after the response was already streaming (a bidi or
		// client-streaming call): the headers are out, so end the stream with the
		// refusal status as trailers.
		setGRPCStatus(w.Header(), http.TrailerPrefix, ref)
	}
	if s.abortStream {
		// The echo guard cut a stream whose headers already went out: reset it
		// (RST_STREAM) instead of ending it cleanly.
		panic(http.ErrAbortHandler)
	}
}

// guardGRPCBody wraps a gRPC request body so every message is inspected before
// it is forwarded (#418): a message carrying a placeholder in scope for this
// destination is refused, never relayed, and so is one that cannot be
// inspected (oversize, compressed, malformed). Messages without one are
// released as they arrive. The placeholder set and the scoping are the secret
// swap's own (PlaceholderNames, placeholderInScope); the swap itself still
// handles metadata only. With no placeholder in scope there is nothing to
// protect and the body streams verbatim.
func (p *Proxy) guardGRPCBody(s *requestScope) {
	if s.req.Body == nil || s.req.Body == http.NoBody {
		return
	}
	var phs [][]byte
	for _, name := range p.cfg.PlaceholderNames {
		if name != "" && p.placeholderInScope(name, s.domain) {
			phs = append(phs, []byte(name))
		}
	}
	if len(phs) == 0 {
		return
	}
	maxFrame := p.grpcMaxFrame
	if maxFrame <= 0 {
		maxFrame = maxGRPCFrameBytes
	}
	s.grpcGuard = newGRPCFrameGuard(s.req.Body, phs, maxFrame, func(r grpcRefusal) {
		// Runs on the transport goroutine that reads the body, before the read
		// error is returned, so the deny is recorded before the stream is reset.
		p.emitDeny(s, r.reason, denyExtra{LatencyMs: s.latencyMs(), SwappedRefs: s.swappedNames})
	})
	s.req.Body = s.grpcGuard
}

// setGRPCStatus sets grpc-status and grpc-message on h (prefix is
// http.TrailerPrefix to send them as trailers after the headers went out). The
// message is fixed ASCII text, never request content.
func setGRPCStatus(h http.Header, prefix string, r grpcRefusal) {
	h.Set(prefix+"Grpc-Status", strconv.Itoa(r.code))
	h.Set(prefix+"Grpc-Message", r.message)
}

// forwardH2 is forward's HTTP/2 leg: it sends the (stage-mutated) request over
// the owned upstream connection (h2Upstream) and installs the response on the
// scope. An upstream failure is not a policy decision: like the h1 path it is a
// 502 with no analytics event.
func (p *Proxy) forwardH2(s *requestScope) (endSession bool) {
	outURL := &url.URL{
		Scheme:   "https",
		Host:     net.JoinHostPort(s.domain, strconv.Itoa(s.port)),
		Path:     s.req.URL.Path,
		RawPath:  s.req.URL.RawPath,
		RawQuery: s.req.URL.RawQuery,
	}
	// Inspect the call's first message before any byte goes upstream: a refused
	// call then reaches the upstream not at all (see grpcFirstFrameWait).
	s.grpcGuard.Prime(grpcFirstFrameWait)
	if ref, ok := s.grpcGuard.Refusal(); ok {
		return p.answerGRPCRefusal(s, ref)
	}
	outReq, err := http.NewRequestWithContext(s.req.Context(), s.req.Method, outURL.String(), s.req.Body)
	if err != nil {
		return p.badGateway(s)
	}
	copyGRPCHeaders(outReq.Header, s.req.Header)
	// A stage that buffered or rewrote the body left an exact length; otherwise the
	// client body streams full-duplex with unknown length.
	outReq.ContentLength = s.req.ContentLength
	var rb *h2RetryBody
	if s.req.Body == nil || s.req.Body == http.NoBody {
		outReq.Body = http.NoBody
	} else {
		rb = &h2RetryBody{rc: s.req.Body}
		outReq.Body = rb
	}
	outReq.Host = s.domain

	// Reserve an upstream stream (dialing if needed), THEN charge the per-user
	// limit, THEN send: a stream whose dial the SSRF dialer refuses is never
	// charged (#759), and a charge that denies writes nothing upstream (no HEADERS
	// frame, so no swapped secret) and gives the reservation back.
	//
	// A conn can fail between the reserve and the send (GOAWAY, closed by the
	// upstream's max-requests or max-age; the window includes the charge) or
	// refuse the stream. net/http's pooled transport retries those; a conn we
	// own must too, once, and only when the upstream cannot have processed the
	// request and none of the body was read. chargeUserLimitNow is a no-op the
	// second time (it clears s.chargeLimit), so a retry is never charged twice.
	// If the retry's redial is then SSRF-refused the stream was already charged:
	// the same rare gap as the h1 stale-conn redial in forward.
	var resp *http.Response
	for attempt := 0; ; attempt++ {
		cc, err := s.rt.reserve(s.req.Context(), outURL.Host)
		if err != nil {
			// A dial the SSRF-safe dialer refused is audited here (#391);
			// ordinary failures remain a plain 502 with no event.
			p.recordSSRFDeny(s, err)
			rb.closeNow()
			return p.badGateway(s)
		}
		if p.h2AfterReserve != nil {
			p.h2AfterReserve(cc)
		}
		if p.chargeUserLimitNow(s) {
			s.rt.release(cc)
			return true
		}
		resp, err = cc.RoundTrip(outReq)
		if err == nil {
			break
		}
		if attempt == 0 && h2NeverProcessed(err) && (rb == nil || rb.unread()) {
			if rb != nil {
				rb.rearm()
			}
			continue
		}
		rb.closeNow()
		if ref, ok := s.grpcGuard.Refusal(); ok {
			return p.answerGRPCRefusal(s, ref)
		}
		return p.badGateway(s)
	}
	s.resp = resp
	s.countResponseBody()
	return false
}

// answerGRPCRefusal ends a call the body guard refused before any response
// started: a trailers-only gRPC status, not a 502. The deny is already recorded
// (the guard reports it when it refuses).
func (p *Proxy) answerGRPCRefusal(s *requestScope, ref grpcRefusal) (endSession bool) {
	s.grpcGuard.markAnswered()
	if sink, isH2 := s.out.(h2Sink); isH2 {
		sink.grpcStatus(ref)
	}
	return true
}

// copyGRPCHeaders copies every header from src to dst except the strip set shared
// with the h1 stage (strippedRequestHeaders) and the headers src's Connection
// names: they describe one transport hop, or Warden, and must not cross the proxy
// boundary. "TE: trailers" (gRPC) is kept.
func copyGRPCHeaders(dst, src http.Header) {
	named := make(map[string]struct{})
	for _, k := range connectionTokens(src) {
		named[http.CanonicalHeaderKey(k)] = struct{}{}
	}
	for key, vals := range src {
		ck := http.CanonicalHeaderKey(key)
		if _, hop := strippedRequestHeaders[ck]; hop {
			continue
		}
		if _, hop := named[ck]; hop {
			continue
		}
		for _, v := range vals {
			dst.Add(key, v)
		}
	}
	if isTETrailers(src) {
		dst.Set("TE", "trailers")
	}
}
